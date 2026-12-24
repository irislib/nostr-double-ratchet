import {
  AppKeys,
  applyAppKeysSnapshotPreservingLabels,
  buildAppKeysFilter,
} from "../AppKeys.js";
import {
  SessionManager,
  type QueuedMessageDiagnostic,
  type SendMessageOptions,
} from "../SessionManager.js";
import {
  type ChatSettingsPayloadV1,
  type ExpirationOptions,
  MESSAGE_EVENT_KIND,
  type ReceiptType,
  type Rumor,
} from "../types.js";
import { type VerifiedEvent } from "nostr-tools";
import { buildMessageAuthorSubscriptionFilters } from "../directMessageSubscriptions.js";
import { NdrRuntimeCore } from "./NdrRuntimeCore.js";
import type { NdrRuntimeState } from "../NdrRuntime.js";
import { cloneAppKeys } from "./runtimeInternals.js";

export abstract class NdrRuntimeMessaging extends NdrRuntimeCore {
  async sendEvent(
    recipientPubkey: string,
    event: Partial<Rumor>,
    ownerPubkey?: string,
    options?: { includeLocalSiblings?: boolean },
  ): Promise<Rumor | undefined> {
    return this.withSessionManager(
      this.resolveActiveOwnerPubkey(ownerPubkey),
      (manager) =>
        options
          ? manager.sendEvent(recipientPubkey, event, options)
          : manager.sendEvent(recipientPubkey, event),
    );
  }

  /** See `SessionManager.sendToOwnDevice`. */
  async sendToOwnDevice(device: string, rumor: Rumor, ownerPubkey?: string): Promise<boolean> {
    return this.withSessionManager(
      this.resolveActiveOwnerPubkey(ownerPubkey),
      (manager) => manager.sendToOwnDevice(device, rumor),
    );
  }

  async queuedMessageDiagnostics(
    innerEventId?: string,
    ownerPubkey?: string,
  ): Promise<QueuedMessageDiagnostic[]> {
    const manager = await this.waitForSessionManager(
      this.resolveActiveOwnerPubkey(ownerPubkey),
    );
    return manager.queuedMessageDiagnostics(innerEventId);
  }

  async sendMessage(
    recipientPubkey: string,
    content: string,
    options: SendMessageOptions = {},
    ownerPubkey?: string,
  ): Promise<Rumor> {
    return this.withSessionManager(
      this.resolveActiveOwnerPubkey(ownerPubkey),
      (manager) => manager.sendMessage(recipientPubkey, content, options),
    );
  }

  async sendChatSettings(
    recipientPubkey: string,
    messageTtlSeconds: ChatSettingsPayloadV1["messageTtlSeconds"],
    ownerPubkey?: string,
  ): Promise<Rumor> {
    return this.withSessionManager(
      this.resolveActiveOwnerPubkey(ownerPubkey),
      (manager) => manager.sendChatSettings(recipientPubkey, messageTtlSeconds),
    );
  }

  async setChatSettingsForPeer(
    peerPubkey: string,
    messageTtlSeconds: ChatSettingsPayloadV1["messageTtlSeconds"],
    ownerPubkey?: string,
  ): Promise<Rumor> {
    return this.withSessionManager(
      this.resolveActiveOwnerPubkey(ownerPubkey),
      (manager) =>
        manager.setChatSettingsForPeer(peerPubkey, messageTtlSeconds),
    );
  }

  async sendReceipt(
    recipientPubkey: string,
    receiptType: ReceiptType,
    messageIds: string[],
    ownerPubkey?: string,
  ): Promise<Rumor | undefined> {
    return this.withSessionManager(
      this.resolveActiveOwnerPubkey(ownerPubkey),
      (manager) =>
        manager.sendReceipt(recipientPubkey, receiptType, messageIds),
    );
  }

  async sendTyping(
    recipientPubkey: string,
    ownerPubkey?: string,
  ): Promise<Rumor> {
    return this.withSessionManager(
      this.resolveActiveOwnerPubkey(ownerPubkey),
      (manager) => manager.sendTyping(recipientPubkey),
    );
  }

  async setDefaultExpiration(
    options: ExpirationOptions | undefined,
    ownerPubkey?: string,
  ): Promise<void> {
    const manager = await this.waitForSessionManager(
      this.resolveActiveOwnerPubkey(ownerPubkey),
    );
    await manager.setDefaultExpiration(options);
  }

  async setExpirationForPeer(
    peerPubkey: string,
    options: ExpirationOptions | null | undefined,
    ownerPubkey?: string,
  ): Promise<void> {
    const manager = await this.waitForSessionManager(
      this.resolveActiveOwnerPubkey(ownerPubkey),
    );
    await manager.setExpirationForPeer(peerPubkey, options);
  }

  async setExpirationForGroup(
    groupId: string,
    options: ExpirationOptions | null | undefined,
    ownerPubkey?: string,
  ): Promise<void> {
    const manager = await this.waitForSessionManager(
      this.resolveActiveOwnerPubkey(ownerPubkey),
    );
    await manager.setExpirationForGroup(groupId, options);
  }

  async deleteChat(userPubkey: string, ownerPubkey?: string): Promise<void> {
    return this.withSessionManager(
      this.resolveActiveOwnerPubkey(ownerPubkey),
      (manager) => manager.deleteChat(userPubkey),
    );
  }

  async resolveBaseAppKeys(
    ownerPubkey: string,
    timeoutMs: number = this.appKeysFetchTimeoutMs,
  ): Promise<AppKeys> {
    const initialTimeoutMs = Math.min(this.appKeysFastTimeoutMs, timeoutMs);
    let fetchError: unknown;
    const resolveSnapshot = (snapshot: {
      appKeys: AppKeys;
      createdAt: number;
    }): AppKeys => {
      // Read current state after the wait: a completed query or live update may
      // have supplied a newer verified base while this subscription was open.
      return cloneAppKeys(
        applyAppKeysSnapshotPreservingLabels({
          currentAppKeys: this.appKeysManager?.getAppKeys(),
          currentCreatedAt: this.state.lastAppKeysCreatedAt,
          incomingAppKeys: snapshot.appKeys,
          incomingCreatedAt: snapshot.createdAt,
        }).appKeys,
      );
    };
    try {
      const existingKeys = await AppKeys.waitForSnapshot(
        ownerPubkey,
        this.nostrSubscribe,
        initialTimeoutMs,
        this.ownerIdentityKey,
      );
      if (existingKeys) {
        return resolveSnapshot(existingKeys);
      }
    } catch (error) {
      fetchError = error;
    }

    const localKeys = this.appKeysManager?.getAppKeys();
    if (localKeys && localKeys.getAllDevices().length > 0) {
      return cloneAppKeys(localKeys);
    }

    if (timeoutMs > initialTimeoutMs) {
      try {
        const remaining = Math.max(timeoutMs - initialTimeoutMs, 0);
        const existingKeys = await AppKeys.waitForSnapshot(
          ownerPubkey,
          this.nostrSubscribe,
          remaining,
          this.ownerIdentityKey,
        );
        if (existingKeys) {
          return resolveSnapshot(existingKeys);
        }
      } catch (error) {
        fetchError = error;
      }
    }

    if (fetchError) throw fetchError;
    return new AppKeys();
  }

  startAppKeysSubscription(ownerPubkey: string): void {
    if (
      this.appKeysSubscriptionCleanup &&
      this.appKeysSubscriptionOwnerPubkey === ownerPubkey
    ) {
      return;
    }

    this.stopAppKeysSubscription();
    this.appKeysSubscriptionOwnerPubkey = ownerPubkey;

    this.appKeysSubscriptionCleanup = this.nostrSubscribe(
      buildAppKeysFilter(ownerPubkey),
      async (event) => {
        if (event.pubkey !== ownerPubkey) return;
        try {
          const incomingAppKeys = AppKeys.fromEvent(
            event,
            this.ownerIdentityKey,
          );
          await this.applyIncomingAppKeys(incomingAppKeys, event.created_at);
          this.feedSessionManagerEvent(event);
        } catch {
          // Ignore invalid AppKeys events.
        }
      },
    );

    this.syncState({
      ownerPubkey,
      appKeysSubscriptionActive: true,
    });
  }

  stopAppKeysSubscription(): void {
    this.appKeysSubscriptionCleanup?.();
    this.appKeysSubscriptionCleanup = null;
    this.appKeysSubscriptionOwnerPubkey = null;
    this.syncState({
      appKeysSubscriptionActive: false,
    });
  }

  protected syncDirectMessageSubscription(): void {
    // The local recipient does not rotate with peer ratchets. Keep its history
    // subscription open, and apply identity changes independently of throttling.
    const nextRecipient = this.delegateManager?.getIdentityPublicKey() ?? null;
    if (nextRecipient !== this.directMessageSubscriptionRecipient) {
      this.directMessageRecipientSubscriptionCleanup?.();
      this.directMessageRecipientSubscriptionCleanup = null;
      this.directMessageSubscriptionRecipient = nextRecipient;
      if (nextRecipient) {
        this.directMessageRecipientSubscriptionCleanup = this.nostrSubscribe(
          { kinds: [MESSAGE_EVENT_KIND], "#p": [nextRecipient] },
          (event) => {
            this.processReceivedEvent(event);
          },
        );
      }
    }

    // The relay REQ for direct messages is filtered by author pubkeys, but
    // the double-ratchet rotates `theirCurrentNostrPublicKey` /
    // `theirNextNostrPublicKey` every step. Without throttling, every
    // received message recomputes a new author set and forces every relay
    // to replay all matching historical events — measured at 5–10 s of
    // sub churn during an active chat.
    //
    //   1. Identical author set → no-op.
    //   2. Newly added authors are subscribed immediately. They may already
    //      have relay events waiting, and delaying them can miss live delivery.
    //   3. Pure removals honour a 1.5 s trailing throttle so bursts of
    //      ratchet steps collapse into one relay REQ. If the throttle window
    //      has not elapsed we schedule a single trailing flush so stale
    //      authors are eventually dropped even if no other runtime activity
    //      comes along to call us again.
    const THROTTLE_MS = 1500;

    // Relays refuse one filter with thousands of authors, and refusing it
    // stops all delivery. Subscribe in chunks, and past the limit leave out
    // keys that only have missed messages from old ratchet periods.
    // A host-supplied session manager may predate the prioritized query.
    const manager = this.sessionManager;
    const plan = buildMessageAuthorSubscriptionFilters(
      manager?.getPrioritizedMessageAuthorPubkeys?.() ?? manager?.getAllMessagePushAuthorPubkeys() ?? [],
    );
    const nextAuthors = plan.filters.flatMap((filter) => filter.authors ?? []).sort();

    if (
      nextAuthors.length === this.directMessageSubscriptionAuthors.length &&
      nextAuthors.every(
        (author, index) =>
          author === this.directMessageSubscriptionAuthors[index],
      )
    ) {
      return;
    }

    const currentAuthors = this.directMessageSubscriptionAuthors;
    const addedAuthors = nextAuthors.filter(
      (author) => !currentAuthors.includes(author),
    );
    const now = Date.now();
    const elapsed = now - this.directMessageSubscriptionLastChangeMs;
    if (elapsed < THROTTLE_MS && addedAuthors.length === 0) {
      if (this.directMessageSubscriptionThrottleTimer === null) {
        this.directMessageSubscriptionThrottleTimer = setTimeout(() => {
          this.directMessageSubscriptionThrottleTimer = null;
          this.syncDirectMessageSubscription();
        }, THROTTLE_MS - elapsed);
      }
      return;
    }

    if (this.directMessageSubscriptionThrottleTimer !== null) {
      clearTimeout(this.directMessageSubscriptionThrottleTimer);
      this.directMessageSubscriptionThrottleTimer = null;
    }

    this.directMessageSubscriptionAuthors = nextAuthors;
    this.directMessageSubscriptionLastChangeMs = now;

    // Only chunks whose authors changed are replaced; the rest keep running.
    const wanted = new Map(plan.filters.map((filter) => [filter.authors!.join(), filter]));
    for (const [key, close] of this.directMessageSubscriptionChunks) {
      if (wanted.has(key)) continue;
      close();
      this.directMessageSubscriptionChunks.delete(key);
    }
    for (const [key, filter] of wanted) {
      if (this.directMessageSubscriptionChunks.has(key)) continue;
      this.directMessageSubscriptionChunks.set(key, this.nostrSubscribe(filter, (event) => {
        this.processReceivedEvent(event);
      }));
    }
  }

  async refreshOwnAppKeysFromRelay(
    ownerPubkey: string,
    timeoutMs: number = this.appKeysFastTimeoutMs,
  ): Promise<boolean> {
    const nextSnapshot = await AppKeys.waitForSnapshot(
      ownerPubkey,
      this.nostrSubscribe,
      timeoutMs,
      this.ownerIdentityKey,
    );
    if (!nextSnapshot) {
      return false;
    }

    const update = await this.applyIncomingAppKeys(
      nextSnapshot.appKeys,
      nextSnapshot.createdAt,
    );
    return update !== "stale";
  }

  protected abstract feedSessionManagerEvent(event: VerifiedEvent): boolean;

  protected abstract resolveActiveOwnerPubkey(ownerPubkey?: string): string;

  protected abstract withSessionManager<T>(
    ownerPubkey: string,
    operation: (manager: SessionManager) => Promise<T>,
  ): Promise<T>;

  protected abstract applyIncomingAppKeys(
    incomingAppKeys: AppKeys,
    incomingCreatedAt: number,
    canonical?: boolean,
  ): Promise<"advanced" | "stale" | "merged_equal_timestamp">;

  protected abstract syncState(
    patch: Partial<
      Omit<
        NdrRuntimeState,
        | "isCurrentDeviceRegistered"
        | "hasKnownRegisteredDevices"
        | "noPreviousDevicesFound"
        | "requiresDeviceRegistration"
        | "canSendPrivateMessages"
      >
    >,
  ): void;
}
