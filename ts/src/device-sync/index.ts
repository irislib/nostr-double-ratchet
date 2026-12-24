/**
 * Fills in what a person's own devices are missing from each other, over any private
 * channel. The Rust twin is the `nostr-double-ratchet-sync` crate, whose README explains
 * what an app plugs in and who may get earlier history.
 */
export { DeviceAccess, type DeviceAccessData } from "./access.js";
export {
  DeviceSync, type DeviceSyncComparison, type DeviceSyncComparisonClass, type DeviceSyncHost,
  type DeviceSyncLimits, type DeviceSyncOutcome,
} from "./exchange.js";
export {
  DEVICE_SYNC_KIND, parseDeviceSyncPacket, type DeviceSyncEntry, type DeviceSyncPacket, type DeviceSyncWindow,
} from "./packet.js";
