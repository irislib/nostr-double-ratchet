const PROTOCOL = "ndr-local-sibling-copy"
const HEX = /^[0-9a-f]{64}$/

export interface OwnDeviceCopy {
  /** The person this conversation is with, as named by the device that wrote the message. */
  conversationOwner: string
  rumor: string
}

/**
 * The Rust engine puts a rumor for a person's other devices in an envelope that names the
 * conversation. Only read one from a session with one of the person's own devices: from
 * anybody else it is not a message. Forwarded messages of other people are left alone.
 */
export function readOwnDeviceCopy(text: string): OwnDeviceCopy | undefined {
  if (!text.includes(PROTOCOL)) return undefined
  try {
    const copy = JSON.parse(text) as Record<string, unknown> | null
    if (
      copy?.protocol !== PROTOCOL ||
      copy.version !== 1 ||
      copy.original_sender_device != null ||
      typeof copy.conversation_owner !== "string" ||
      !HEX.test(copy.conversation_owner) ||
      typeof copy.payload !== "string"
    ) {
      return undefined
    }
    const bytes = Uint8Array.from(atob(copy.payload), (char) => char.charCodeAt(0))
    return {
      conversationOwner: copy.conversation_owner,
      rumor: new TextDecoder("utf-8", { fatal: true }).decode(bytes),
    }
  } catch {
    return undefined
  }
}
