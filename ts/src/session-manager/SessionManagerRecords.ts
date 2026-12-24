import { Rumor, Unsubscribe } from "../types.js";
import { AppKeys } from "../AppKeys.js";
import {
  type AppKeysSnapshotDecision,
  type KnownAppKeysSnapshot,
} from "../multiDevice.js";
import { createSessionFromAccept } from "../inviteUtils.js";
import { type VerifiedEvent } from "nostr-tools";
import {
  classifyMessageOrigin,
  isCrossDeviceSelfOrigin,
  isSelfOrigin,
} from "../MessageOrigin.js";
import { DeviceRecordActor } from "./DeviceRecordActor.js";
import { UserRecordActor } from "./UserRecordActor.js";
import { sessionMessageAuthorPubkeys } from "./messageAuthors.js";
import { buildMessageAuthorSubscriptionFilters } from "../directMessageSubscriptions.js";
import type { OnEventCallback, OnEventMeta } from "./types.js";
import { SessionManagerCore } from "./SessionManagerCore.js";
import {
  MAX_PENDING_DIRECT_MESSAGES,
  type PendingInviteResponse,
} from "./managerInternals.js";

const MAX_DECRYPTED_EVENT_IDS = 4096;

export abstract class SessionManagerRecords extends SessionManagerCore {
  protected readonly decryptedEventIds = new Set<string>();

  protected getOrCreateUserRecord(userPubkey: string): UserRecordActor {
    let rec = this.userRecords.get(userPubkey);
    if (!rec) {
      rec = new UserRecordActor(userPubkey, {
        manager: {
          localOwnerProof: () => this.userRecords.get(this.ownerPublicKey)?.ownerProofForDevice(this.deviceId),
          updateDelegateMapping: (ownerPubkey, appKeys) => {
            this.updateDelegateMapping(ownerPubkey, appKeys);
          },
          removeDelegateMapping: (deviceId) => {
            this.delegateToOwner.delete(deviceId);
          },
          handleDeviceRumor: (ownerPubkey, deviceId, rumor, outerEvent, conversationOwner) => {
            this.handleDeviceRumor(ownerPubkey, deviceId, rumor, outerEvent, conversationOwner);
          },
          persistUserRecord: (ownerPubkey) => {
            const persisted = this.storeUserRecord(ownerPubkey);
            this.notifyMessagePushAuthorsChanged();
            return persisted;
          },
        },
        nostr: this.nostrFacade,
        messageQueue: this.messageQueue,
        discoveryQueue: this.discoveryQueue,
        ourDeviceId: this.deviceId,
        ourOwnerPubkey: this.ownerPublicKey,
        identityKey: this.identityKey,
      });
      this.userRecords.set(userPubkey, rec);
    }
    return rec;
  }

  protected handleDeviceRumor(
    ownerPubkey: string,
    deviceId: string,
    event: Rumor,
    outerEvent?: VerifiedEvent,
    conversationOwner?: string,
  ): void {
    const userRecord = this.userRecords.get(ownerPubkey);
    const knownDevice =
      ownerPubkey === deviceId ||
      userRecord?.appKeys
        ?.getAllDevices()
        .some((device) => device.identityPubkey === deviceId) ||
      false;

    if (
      ownerPubkey !== this.ownerPublicKey &&
      (!userRecord?.appKeys || !knownDevice)
    ) {
      this.setupUser(ownerPubkey).catch(() => {});
    }

    this.maybeAutoAdoptChatSettings(event, ownerPubkey);

    const origin = classifyMessageOrigin({
      ourOwnerPubkey: this.ownerPublicKey,
      ourDevicePubkey: this.deviceId,
      senderOwnerPubkey: ownerPubkey,
      senderDevicePubkey: deviceId,
    });

    const meta: OnEventMeta = {
      fromDeviceId: deviceId,
      outerEventId: outerEvent?.id,
      senderOwnerPubkey: ownerPubkey,
      senderDevicePubkey: deviceId,
      origin,
      isSelf: isSelfOrigin(origin),
      isCrossDeviceSelf: isCrossDeviceSelfOrigin(origin),
      ...(conversationOwner ? { conversationOwnerPubkey: conversationOwner } : {}),
    };

    if (this.durableSessionEvents.handles(event.kind) && userRecord) {
      this.durableSessionEvents.enqueue(userRecord, {
        id: `${deviceId}:${event.id}`, event, sender: ownerPubkey, meta,
      });
      return;
    }

    void this.emitEvent({
      type: "decryptedMessage",
      event,
      sender: ownerPubkey,
      senderDevice: deviceId,
      meta,
    });
  }

  protected upsertDeviceRecord(
    userRecord: UserRecordActor,
    deviceId: string,
  ): DeviceRecordActor {
    return userRecord.ensureDevice(deviceId);
  }

  /** Resolve a known delegate device pubkey to its account owner. */
  protected resolveToOwner(pubkey: string): string {
    return this.delegateToOwner.get(pubkey) || pubkey;
  }

  /** Replace the persisted delegate-to-owner mapping from an AppKeys roster. */
  protected updateDelegateMapping(ownerPubkey: string, appKeys: AppKeys): void {
    const userRecord = this.getOrCreateUserRecord(ownerPubkey);
    const newDeviceIdentities = new Set(
      appKeys
        .getAllDevices()
        .map((d) => d.identityPubkey)
        .filter(Boolean) as string[],
    );

    // Remove stale mappings for devices no longer in AppKeys
    const oldIdentities = (userRecord.appKeys?.getAllDevices() || [])
      .map((d) => d.identityPubkey)
      .filter(Boolean) as string[];
    for (const identity of oldIdentities) {
      if (!newDeviceIdentities.has(identity)) {
        this.delegateToOwner.delete(identity);
        this.messageQueue.removeForTarget(identity).catch(() => {});
      }
    }

    // Store AppKeys in user record (single source of truth)
    userRecord.appKeys = appKeys;

    // Update in-memory mapping for current devices
    for (const identity of newDeviceIdentities) {
      this.delegateToOwner.set(identity, ownerPubkey);
    }

    this.retryPendingInviteResponses(ownerPubkey, appKeys);

    // Persist
    this.storeUserRecord(ownerPubkey).catch(() => {});
  }

  protected queuePendingInviteResponse(response: PendingInviteResponse): void {
    if (this.pendingInviteResponses.has(response.eventId)) {
      return;
    }

    if (this.pendingInviteResponses.size >= 1000) {
      const oldest = this.pendingInviteResponses.keys().next().value;
      if (oldest) {
        this.pendingInviteResponses.delete(oldest);
      }
    }

    this.pendingInviteResponses.set(response.eventId, response);
  }

  protected queuePendingDirectMessage(event: VerifiedEvent): void {
    if (this.pendingDirectMessages.has(event.id)) {
      return;
    }

    if (this.pendingDirectMessages.size >= MAX_PENDING_DIRECT_MESSAGES) {
      const oldest = this.pendingDirectMessages.keys().next().value;
      if (oldest) {
        this.pendingDirectMessages.delete(oldest);
      }
    }

    this.pendingDirectMessages.set(event.id, event);
  }

  protected processDirectMessageEvent(event: VerifiedEvent): boolean {
    // Relay copies of a pending envelope must share the existing per-session
    // failed-attempt memo. Changed/new session keys still retry normally.
    event = this.pendingDirectMessages.get(event.id) ?? event;

    // Shared ratchet authors can deliver another device's encrypted copy. The
    // signed outer recipient is routing metadata; p-less legacy messages and
    // owner-addressed copies still need the normal authenticated decrypt path.
    const recipients = event.tags.filter((tag) => tag[0] === "p" && tag[1]);
    if (recipients.length > 0 && !recipients.some((tag) =>
      tag[1] === this.deviceId || tag[1] === this.ourPublicKey || tag[1] === this.ownerPublicKey,
    )) {
      this.pendingDirectMessages.delete(event.id);
      return true;
    }

    // Separate relay subscriptions can supply new objects for the same envelope.
    // Only successfully delivered plaintext is deduplicated; missing keys remain retryable.
    if (this.decryptedEventIds.has(event.id)) return true;

    const knownAuthors: DeviceRecordActor[] = [];
    const otherDevices: DeviceRecordActor[] = [];
    for (const userRecord of this.userRecords.values()) {
      for (const device of userRecord.devices.values()) {
        const sessions = [device.activeSession, ...device.inactiveSessions];
        const knowsAuthor = sessions.some((session) =>
          session && sessionMessageAuthorPubkeys(session).includes(event.pubkey),
        );
        (knowsAuthor ? knownAuthors : otherDevices).push(device);
      }
    }

    // Cold handshakes can attempt header decryption for any author. Try known
    // ratchet authors first, retaining the full fallback for new peer keys.
    for (const device of [...knownAuthors, ...otherDevices]) {
      if (device.processReceivedEvent(event)) {
        this.decryptedEventIds.add(event.id);
        if (this.decryptedEventIds.size > MAX_DECRYPTED_EVENT_IDS) {
          const oldest = this.decryptedEventIds.values().next().value;
          if (oldest) this.decryptedEventIds.delete(oldest);
        }
        this.syncLegacyDirectMessageSubscription();
        this.pendingDirectMessages.delete(event.id);
        return true;
      }
    }
    return false;
  }

  protected retryPendingDirectMessages(): void {
    for (const event of Array.from(this.pendingDirectMessages.values())) {
      this.processDirectMessageEvent(event);
    }
  }

  protected installInviteResponseSession(
    response: PendingInviteResponse,
    appKeys?: AppKeys | null,
  ): boolean {
    // Duplicate relay deliveries can pass the caller's check before its awaits.
    // Never replace an established ratchet with the same handshake's initial state.
    if (this.processedInviteResponses.has(response.eventId)) return true;

    const isSingleDevice = response.deviceId === response.ownerPublicKey;
    const isAuthorized =
      isSingleDevice ||
      (appKeys
        ?.getAllDevices()
        .some((device) => device.identityPubkey === response.deviceId) ??
        false);

    if (!isAuthorized) {
      return false;
    }

    const userRecord = this.getOrCreateUserRecord(response.ownerPublicKey);
    const deviceRecord = this.upsertDeviceRecord(userRecord, response.deviceId);

    const session = createSessionFromAccept({
      theirPublicKey: response.inviteeSessionPublicKey,
      ourSessionPrivateKey: response.ephemeralPrivateKey,
      sharedSecret: response.sharedSecret,
      isSender: false,
      name: response.eventId,
    });

    deviceRecord.installSession(session, true);
    this.pendingInviteResponses.delete(response.eventId);
    this.processedInviteResponses.add(response.eventId);
    this.storeUserRecord(response.ownerPublicKey).catch(() => {});
    this.notifyMessagePushAuthorsChanged();
    this.retryPendingDirectMessages();
    return true;
  }

  protected retryPendingInviteResponses(
    ownerPubkey: string,
    appKeys?: AppKeys,
  ): void {
    for (const response of this.pendingInviteResponses.values()) {
      if (response.ownerPublicKey !== ownerPubkey) {
        continue;
      }

      this.installInviteResponseSession(response, appKeys);
    }
  }

  /** Check whether the owner's current AppKeys roster authorizes a device. */
  protected isDeviceAuthorized(ownerPubkey: string, deviceId: string): boolean {
    const appKeys = this.userRecords.get(ownerPubkey)?.appKeys;
    if (!appKeys) return false;
    return appKeys.getAllDevices().some((d) => d.identityPubkey === deviceId);
  }

  async setupUser(userPubkey: string): Promise<void> {
    const existing = this.userSetupPromises.get(userPubkey);
    if (existing) {
      return existing;
    }

    const setupPromise = this.doSetupUser(userPubkey).finally(() => {
      if (this.userSetupPromises.get(userPubkey) === setupPromise) {
        this.userSetupPromises.delete(userPubkey);
      }
    });
    this.userSetupPromises.set(userPubkey, setupPromise);
    return setupPromise;
  }

  protected async doSetupUser(userPubkey: string): Promise<void> {
    const userRecord = this.getOrCreateUserRecord(userPubkey);
    await userRecord.ensureSetup().catch(() => {});

    const latestAppKeys = await this.fetchAppKeysSnapshot(userPubkey, 50).catch(
      () => null,
    );
    if (latestAppKeys) {
      await this.applyTrustedAppKeysSnapshot({
        ownerPubkey: userPubkey,
        ...latestAppKeys,
      }).catch(() => {});
      return;
    }

    const shouldTrySingleDeviceInviteFallback =
      userPubkey !== this.ownerPublicKey ||
      this.deviceId === this.ownerPublicKey;

    if (
      shouldTrySingleDeviceInviteFallback &&
      !userRecord.appKeys &&
      !userRecord.devices.has(userPubkey)
    ) {
      const directDevice = this.upsertDeviceRecord(userRecord, userPubkey);
      await directDevice.ensureSetup().catch(() => {});
      await this.storeUserRecord(userPubkey).catch(() => {});
    }
  }

  onEvent(callback: OnEventCallback) {
    this.internalSubscriptions.add(callback);

    return () => {
      this.internalSubscriptions.delete(callback);
    };
  }

  onMessagePushAuthorsChanged(callback: () => void): Unsubscribe {
    this.messagePushAuthorCallbacks.add(callback);
    callback();
    return () => {
      this.messagePushAuthorCallbacks.delete(callback);
    };
  }

  protected notifyMessagePushAuthorsChanged(): void {
    for (const callback of this.messagePushAuthorCallbacks) {
      callback();
    }
    this.syncLegacyDirectMessageSubscription();
  }

  protected syncLegacyDirectMessageSubscription(): void {
    if (!this.legacyNostrSubscribe) return;
    const plan = buildMessageAuthorSubscriptionFilters(this.getPrioritizedMessageAuthorPubkeys());
    const nextAuthors = plan.filters.flatMap((filter) => filter.authors ?? []).sort();
    if (
      nextAuthors.length === this.legacyDirectMessageAuthors.length &&
      nextAuthors.every(
        (author, index) => author === this.legacyDirectMessageAuthors[index],
      )
    ) {
      return;
    }

    this.legacyDirectMessageSubscription?.();
    this.legacyDirectMessageSubscription = null;
    this.legacyDirectMessageAuthors = nextAuthors;
    if (nextAuthors.length === 0) {
      return;
    }

    const subscribe = this.legacyNostrSubscribe;
    const closers = plan.filters.map((filter) => subscribe(filter, (event) => {
      this.processReceivedEvent(event);
    }));
    this.legacyDirectMessageSubscription = () => {
      for (const close of closers) close();
    };
  }

  abstract applyTrustedAppKeysSnapshot(
    snapshot: KnownAppKeysSnapshot,
  ): Promise<AppKeysSnapshotDecision>;

  abstract getAllMessagePushAuthorPubkeys(): string[];

  abstract getPrioritizedMessageAuthorPubkeys(): string[];

  abstract processReceivedEvent(event: VerifiedEvent): boolean;

  protected abstract maybeAutoAdoptChatSettings(
    event: Rumor,
    fromOwnerPubkey: string,
  ): void;

  protected abstract storeUserRecord(publicKey: string): Promise<void>;
}
