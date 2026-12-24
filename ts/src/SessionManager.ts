import { GROUP_SENDER_KEY_DISTRIBUTION_KIND } from "./GroupMeta.js";
import { parseSenderKeyDistribution } from "./SenderKey.js";
import { parseSenderKeyRepairRequestRumor } from "./SenderKeyRepair.js";
import { groupPublicationContext, groupPublicationInnerEventId } from "./publishing.js";
import {
  IdentityKey,
  NostrSubscribe,
  NostrPublish,
  Rumor,
  CHAT_MESSAGE_KIND,
  CHAT_SETTINGS_KIND,
  RECEIPT_KIND,
  TYPING_KIND,
  ReceiptType,
  ExpirationOptions,
  ChatSettingsPayloadV1,
} from "./types.js";
import { StorageAdapter } from "./StorageAdapter.js";
import { type VerifiedEvent } from "nostr-tools";
import {
  buildRumorEvent,
  ensureMsTag,
  ensureRecipientTag,
} from "./messageBuilders.js";
import {
  applyExpirationPolicy,
  chatSettingsAdoptionForRumor,
  expirationOverrideFromSendOptions,
} from "./session-manager/messagePolicy.js";
import { hydrateUserRecord } from "./session-manager/userRecordHydration.js";
import type {
  DeviceRecord,
  InviteCredentials,
} from "./session-manager/types.js";
import { SessionManagerInvites } from "./session-manager/SessionManagerInvites.js";

export type {
  AcceptInviteOptions,
  AcceptInviteResult,
  DeviceRecord,
  InviteCredentials,
  OnEventCallback,
  OnDurableEventCallback,
  OnEventMeta,
  SessionManagerEvent,
  SessionManagerEventsAvailableCallback,
  UserRecord,
} from "./session-manager/types.js";

export type {
  QueuedMessageDiagnostic,
  QueuedMessageStage,
} from "./session-manager/queueDiagnostics.js";

export interface SendMessageOptions extends ExpirationOptions {
  kind?: number;
  tags?: string[][];
  expiration?: ExpirationOptions | null;
}

export class SessionManager extends SessionManagerInvites {
  /** Canonical local audience for binding a group send to known AppKeys device rosters. */
  groupDevicePubkeys(owners: readonly string[]): string[] {
    const devices = new Set<string>();
    for (const owner of owners) {
      for (const entry of this.userRecords.get(owner)?.appKeys?.getAllDevices() ?? []) {
        devices.add(entry.identityPubkey);
      }
    }
    return [...devices].sort();
  }

  private async sendGroupControlToDevice(
    owner: string,
    device: string,
    rumor: Rumor,
  ): Promise<boolean> {
    await this.init();
    const record = this.userRecords.get(owner);
    if (!record?.ownerProofForDevice(device) || this.resolveToOwner(device) !== owner) return false;
    if (device === this.deviceId) return true;
    await this.messageQueue.add(device, rumor);
    if (!record.ownerProofForDevice(device) || this.resolveToOwner(device) !== owner) {
      await this.messageQueue.removeByTargetAndEventId(device, rumor.id);
      return false;
    }
    // An offline device keeps the intent until its invite/session is ready.
    await record.ensureDevice(device).ensureSetup();
    if (record.devices.get(device)?.state === "session-ready") {
      await this.flushMessageQueue(device);
    }
    return true;
  }

  /** Queue a chain-only repair on its writer's existing private device route. */
  async sendGroupRepairToDevice(owner: string, device: string, rumor: Rumor): Promise<boolean> {
    const request = parseSenderKeyRepairRequestRumor(rumor);
    if (!request || request.requiredRevision !== undefined || rumor.pubkey !== this.deviceId) return false;
    return this.sendGroupControlToDevice(owner, device, rumor);
  }

  /** Queue a sender-key distribution on a specific requesting device's private route. */
  async sendGroupDistributionToDevice(owner: string, device: string, rumor: Rumor): Promise<boolean> {
    if (
      rumor.kind !== GROUP_SENDER_KEY_DISTRIBUTION_KIND ||
      rumor.pubkey !== this.deviceId ||
      !parseSenderKeyDistribution(rumor.content)
    ) {
      return false;
    }
    return this.sendGroupControlToDevice(owner, device, rumor);
  }

  /**
   * Deliver a rumor to one of this person's other devices and to no other. Nothing is kept
   * for later: `false` means that device is not on the signed list or cannot be reached yet.
   */
  async sendToOwnDevice(device: string, rumor: Rumor): Promise<boolean> {
    if (device === this.deviceId) return false;
    const owner = this.ownerPublicKey;
    if (!(await this.sendGroupControlToDevice(owner, device, rumor))) return false;
    if (this.userRecords.get(owner)?.devices.get(device)?.state === "session-ready") return true;
    await this.messageQueue.removeByTargetAndEventId(device, rumor.id);
    return false;
  }

  static createForRuntime(
    ourPublicKey: string,
    identityKey: IdentityKey,
    deviceId: string,
    ownerPublicKey: string,
    inviteKeys: InviteCredentials,
    storage?: StorageAdapter,
  ): SessionManager {
    const noopSubscribe: NostrSubscribe = () => () => {};
    const noopPublish: NostrPublish = async (event) => event as VerifiedEvent;
    const manager = new SessionManager(
      ourPublicKey,
      identityKey,
      deviceId,
      noopSubscribe,
      noopPublish,
      ownerPublicKey,
      inviteKeys,
      storage,
    );
    manager.legacyNostrSubscribe = undefined;
    manager.legacyNostrPublish = undefined;
    return manager;
  }

  async sendEvent(
    recipientIdentityKey: string,
    event: Partial<Rumor>,
    options: { includeLocalSiblings?: boolean } = {},
  ): Promise<Rumor | undefined> {
    await this.init();

    const targets = new Set([recipientIdentityKey]);
    // Group fanout includes our owner explicitly, so it needs only one self-copy.
    if (options.includeLocalSiblings !== false) targets.add(this.ownerPublicKey);
    await Promise.allSettled(Array.from(targets, (target) => this.setupUser(target)));

    // Queue event for devices that don't have sessions yet
    const completeEvent = event as Rumor;
    const queuedDeviceIds = new Set<string>();
    for (const target of targets) {
      const userRecord = this.userRecords.get(target);
      const knownDeviceIds = new Set<string>();

      for (const device of userRecord?.appKeys?.getAllDevices() ?? []) {
        if (device.identityPubkey && device.identityPubkey !== this.deviceId) {
          knownDeviceIds.add(device.identityPubkey);
        }
      }

      for (const deviceId of userRecord?.devices.keys() ?? []) {
        if (deviceId && deviceId !== this.deviceId) {
          knownDeviceIds.add(deviceId);
        }
      }

      if (knownDeviceIds.size > 0) {
        // If we know concrete device ids, queue directly to them so delivery can
        // flush as soon as any invite/session bootstrap completes.
        for (const deviceId of knownDeviceIds) {
          await this.messageQueue.add(deviceId, completeEvent);
          queuedDeviceIds.add(deviceId);
        }
      } else {
        await this.discoveryQueue.add(target, completeEvent);
      }
    }

    const deviceMap = new Map<string, DeviceRecord>();
    for (const target of targets) {
      for (const device of this.getOrCreateUserRecord(target).devices.values()) {
        if (device.deviceId !== this.deviceId) deviceMap.set(device.deviceId, device);
      }
    }
    const devices = Array.from(deviceMap.values());

    // Ratchet all sessions synchronously first, then persist state BEFORE network I/O.
    //
    // This is important for apps that "fire and forget" sendEvent() (e.g. UI click handlers):
    // if the page reloads/crashes while publishes are still in-flight, we still want the
    // updated session keys to be on disk so the next incoming message can be decrypted.
    const toPublish: Parameters<NostrPublish>[0][] = [];
    const sentDeviceIds: string[] = [];
    for (const device of devices) {
      // Check if device is still authorized
      const deviceOwner = this.resolveToOwner(device.deviceId);
      if (
        deviceOwner !== device.deviceId &&
        !this.isDeviceAuthorized(deviceOwner, device.deviceId)
      ) {
        continue;
      }

      const verifiedEvent = device.prepareOutboundEvent(completeEvent);
      if (!verifiedEvent) {
        continue;
      }
      toPublish.push(verifiedEvent);
      sentDeviceIds.push(device.deviceId);
    }

    // Keep queued messages unpublished if saving their sending keys fails.
    await Promise.all(Array.from(targets, (target) => this.storeUserRecord(target)));

    await Promise.allSettled(
      toPublish.map((evt, i) =>
        this.emitPublish(evt, groupPublicationInnerEventId(completeEvent), groupPublicationContext(completeEvent)).then(() => {
          const deviceId = sentDeviceIds[i];
          this.messageQueue
            .removeByTargetAndEventId(deviceId, (event as Rumor).id)
            .catch(() => {});
          this.flushMessageQueue(deviceId).catch(() => {});
        }),
      ),
    );

    await Promise.allSettled(
      Array.from(queuedDeviceIds).map((deviceId) =>
        this.flushMessageQueue(deviceId),
      ),
    );

    // Return the event with computed ID (same as library would compute)
    return completeEvent;
  }

  async sendMessage(
    recipientPublicKey: string,
    content: string,
    options: SendMessageOptions = {},
  ): Promise<Rumor> {
    const { kind = CHAT_MESSAGE_KIND, tags = [] } = options;

    const now = Date.now();
    const builtTags = ensureMsTag(
      ensureRecipientTag(tags, recipientPublicKey),
      now,
    );

    const groupId = builtTags.find((t) => t[0] === "l")?.[1];
    applyExpirationPolicy({
      kind,
      nowSeconds: Math.floor(now / 1000),
      tags: builtTags,
      expirationOverride: expirationOverrideFromSendOptions(options),
      defaultExpiration: this.expirationSettings.default,
      peerExpiration: this.expirationSettings.peer(recipientPublicKey),
      hasPeerExpiration: this.expirationSettings.hasPeer(recipientPublicKey),
      groupExpiration: groupId
        ? this.expirationSettings.group(groupId)
        : undefined,
      hasGroupExpiration: groupId
        ? this.expirationSettings.hasGroup(groupId)
        : false,
    });

    const rumor = buildRumorEvent({
      kind,
      content,
      tags: builtTags,
      pubkey: this.ourPublicKey,
      nowMs: now,
      ensureMsTag: false,
    });

    // Wait for local queue/state persistence and handoff, never relay ACKs.
    await this.sendEvent(recipientPublicKey, rumor);

    return rumor;
  }

  /**
   * Send an encrypted kind-10448 chat-settings event without an expiration tag.
   */
  async sendChatSettings(
    recipientPublicKey: string,
    messageTtlSeconds: ChatSettingsPayloadV1["messageTtlSeconds"],
  ): Promise<Rumor> {
    const payload: ChatSettingsPayloadV1 = {
      type: "chat-settings",
      v: 1,
      messageTtlSeconds,
    };
    return this.sendMessage(recipientPublicKey, JSON.stringify(payload), {
      kind: CHAT_SETTINGS_KIND,
      expiration: null,
    });
  }

  /**
   * Update a peer's disappearing-message TTL and notify it with chat settings.
   */
  async setChatSettingsForPeer(
    peerPubkey: string,
    messageTtlSeconds: ChatSettingsPayloadV1["messageTtlSeconds"],
  ): Promise<Rumor> {
    if (messageTtlSeconds === undefined) {
      await this.setExpirationForPeer(peerPubkey, undefined);
    } else if (messageTtlSeconds === null || messageTtlSeconds === 0) {
      await this.setExpirationForPeer(peerPubkey, null);
    } else {
      await this.setExpirationForPeer(peerPubkey, {
        ttlSeconds: messageTtlSeconds,
      });
    }

    return this.sendChatSettings(peerPubkey, messageTtlSeconds);
  }

  async sendReceipt(
    recipientPublicKey: string,
    receiptType: ReceiptType,
    messageIds: string[],
  ): Promise<Rumor | undefined> {
    if (messageIds.length === 0) return;
    return this.sendMessage(recipientPublicKey, receiptType, {
      kind: RECEIPT_KIND,
      tags: messageIds.map((id) => ["e", id]),
    });
  }

  async sendTyping(recipientPublicKey: string): Promise<Rumor> {
    return this.sendMessage(recipientPublicKey, "typing", {
      kind: TYPING_KIND,
    });
  }

  protected maybeAutoAdoptChatSettings(
    event: Rumor,
    fromOwnerPubkey: string,
  ): void {
    if (!this.autoAdoptChatSettings) return;
    const adoption = chatSettingsAdoptionForRumor(
      event,
      fromOwnerPubkey,
      this.ownerPublicKey,
    );
    if (!adoption) return;

    this.setExpirationForPeer(adoption.peerPubkey, adoption.options).catch(
      () => {},
    );
  }

  protected storeUserRecord(publicKey: string) {
    const userRecord = this.userRecords.get(publicKey);
    return this.userRecordStorage.storeUserRecord(publicKey, userRecord);
  }

  protected loadUserRecord(publicKey: string) {
    return this.userRecordStorage
      .loadUserRecord(publicKey)
      .then((data) => {
        if (!data) return;
        // A restored ratchet may need an envelope accepted by its previous state.
        this.decryptedEventIds.clear();
        hydrateUserRecord({
          data,
          publicKey,
          getOrCreateUserRecord: (ownerPubkey) =>
            this.getOrCreateUserRecord(ownerPubkey),
          rememberDelegate: (deviceId, ownerPubkey) => {
            this.delegateToOwner.set(deviceId, ownerPubkey);
          },
          rememberProcessedInviteResponse: (eventId) => {
            this.processedInviteResponses.add(eventId);
          },
        });
      })
      .catch(() => {
        // Failed to load user record
      });
  }

  protected loadAllUserRecords() {
    return this.userRecordStorage
      .loadAllUserRecordPubkeys()
      .then((publicKeys) =>
        Promise.all(
          publicKeys.map((publicKey) => this.loadUserRecord(publicKey)),
        ),
      );
  }
}
