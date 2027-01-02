import { invoke } from "@tauri-apps/api/core";
import type {
  AgentsStatus,
  AttachmentInfo,
  AuditReport,
  BackupReport,
  BtServerInfo,
  IrohNodeInfo,
  EntryPayload,
  EntryTemplate,
  EntryView,
  GroupView,
  ImportSummary,
  MediaItem,
  MediaLabels,
  OcrCandidate,
  PairingInfo,
  PeerRegistryView,
  ScreenCapture,
  StorageStats,
  StreamInfo,
  SyncServerInfo,
  TransportDecision,
  VaultInfo,
  WebDavMediaOutcome,
  WebDavVaultOutcome,
  YubikeyOtpInfo,
} from "./types";

const hasTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!hasTauri) {
    throw new Error("VaultCore API доступен только внутри приложения Tauri");
  }
  return invoke<T>(cmd, args);
}

export const api = {
  isTauri: hasTauri,
  vaultCreate: (path: string, password: string) => call<void>("vault_create", { path, password }),
  vaultOpen: (path: string, password: string) => call<VaultInfo>("vault_open", { path, password }),
  vaultLock: () => call<void>("vault_lock"),
  vaultStatus: () => call<boolean>("vault_status"),
  vaultInfo: () => call<VaultInfo>("vault_info"),
  listEntries: () => call<EntryView[]>("list_entries"),
  listGroups: () => call<GroupView[]>("list_groups"),
  search: (query: string) => call<EntryView[]>("search_entries", { query }),
  createEntry: (payload: EntryPayload) => call<EntryView>("create_entry", { payload }),
  updateEntry: (uuid: string, payload: EntryPayload) => call<EntryView>("update_entry", { uuid, payload }),
  deleteEntry: (uuid: string) => call<void>("delete_entry", { uuid }),
  history: (uuid: string) => call<{ fields: Record<string, string>; modified: string | null }[]>("entry_history", { uuid }),
  totpCode: (uri: string, unixTime: number) => call<{ code: string; remaining: number }>("totp_code", { uri, unixTime }),
  generatePassword: (length: number, symbols: boolean, digits: boolean, avoidAmbiguous: boolean) =>
    call<{ value: string; entropyBits: number }>("generate_password", { length, symbols, digits, avoidAmbiguous }),
  generatePassphrase: (words: number, russian: boolean, separator: string, includeNumber: boolean) =>
    call<{ value: string; entropyBits: number }>("generate_passphrase", { words, russian, separator, includeNumber }),
  auditVault: () => call<AuditReport>("audit_vault"),
  parseOcr: (text: string) => call<OcrCandidate[]>("parse_ocr", { text }),
  ocrImage: (base64Image: string) => call<{ text: string; candidates: OcrCandidate[]; qrCodes: string[] }>("ocr_image", { base64Image }),
  decodeQrImage: (base64Image: string) => call<string[]>("decode_qr_image", { base64Image }),
  captureScreen: () => call<ScreenCapture>("capture_screen"),
  shamirSplit: (secret: string) => call<string[]>("shamir_split", { secret }),
  shamirCombine: (shares: string[]) => call<string>("shamir_combine", { shares }),
  shareOnceCreate: (secret: string, ttlSeconds: number, nowUnix: number) =>
    call<string>("share_once_create", { secret, ttlSeconds, nowUnix }),
  shareOnceOpen: (token: string, nowUnix: number) => call<string>("share_once_open", { token, nowUnix }),
  entryTemplates: () => call<EntryTemplate[]>("entry_templates"),
  yubikeyParse: (otp: string) => call<YubikeyOtpInfo>("yubikey_parse", { otp }),
  yubikeyDecrypt: (otp: string, aesKeyHex: string) => call<YubikeyOtpInfo>("yubikey_decrypt", { otp, aesKeyHex }),
  yubikeyHmacSha1: (challenge: string, secret: string) => call<string>("yubikey_hmac_sha1", { challenge, secret }),
  openExternal: (url: string) => call<void>("open_external", { url }),
  exportEmergencyKit: (destPath: string, recoveryShares: string[], notes: string) =>
    call<string>("export_emergency_kit", { destPath, recoveryShares, notes }),
  fetchFavicon: (url: string) => call<string | null>("fetch_favicon", { url }),
  hibpCheckPasswords: (passwords: string[]) => call<number[]>("hibp_check_passwords", { passwords }),
  backupVaultBeforeUpdate: () => call<string>("backup_vault_before_update"),
  autoTypeEntry: (uuid: string) => call<string>("auto_type_entry", { uuid }),
  entryAttachments: (uuid: string) => call<AttachmentInfo[]>("entry_attachments", { uuid }),
  entryAddAttachment: (uuid: string, name: string, sourcePath: string) =>
    call<AttachmentInfo>("entry_add_attachment", { uuid, name, sourcePath }),
  entryReadAttachment: (uuid: string, name: string, destPath: string) =>
    call<number>("entry_read_attachment", { uuid, name, destPath }),
  entryRemoveAttachment: (uuid: string, name: string) => call<void>("entry_remove_attachment", { uuid, name }),
  importFiles: (paths: string[], groupPath: string[]) => call<ImportSummary>("import_files", { paths, groupPath }),
  mergeVault: (path: string, password: string) => call<string>("merge_vault", { path, password }),
  quickUnlockEnable: (password: string) => call<void>("quick_unlock_enable", { password }),
  quickUnlockAvailable: () => call<boolean>("quick_unlock_available"),
  quickUnlock: (path: string) => call<VaultInfo>("quick_unlock", { path }),
  quickUnlockDisable: () => call<void>("quick_unlock_disable"),
  secureWindow: () => call<boolean>("secure_window"),
  copySensitive: (value: string, clearAfterSec: number) => call<string>("copy_sensitive", { value, clearAfterSec }),
  mediaOpen: (vaultKeyHex: string) => call<void>("media_open", { vaultKeyHex }),
  mediaImport: (path: string, kind: string) => call<MediaItem>("media_import", { path, kind }),
  mediaList: () => call<MediaItem[]>("media_list"),
  mediaPreview: (id: string) => call<string | null>("media_preview", { id }),
  mediaSetLabels: (id: string, album: string, tags: string[]) => call<MediaLabels>("media_set_labels", { id, album, tags }),
  mediaStats: () => call<StorageStats>("media_stats"),
  mediaClearPreviews: () => call<number>("media_clear_previews"),
  mediaStreamStart: (id: string) => call<StreamInfo>("media_stream_start", { id }),
  mediaStreamStop: () => call<void>("media_stream_stop"),
  mediaExport: (id: string, destPath: string) => call<void>("media_export", { id, destPath }),
  mediaExportBulk: (ids: string[], destDir: string) => call<string[]>("media_export_bulk", { ids, destDir }),
  mediaRemove: (id: string) => call<void>("media_remove", { id }),
  peersLoad: (path: string) => call<PeerRegistryView>("peers_load", { path }),
  peersSave: (path: string, registry: PeerRegistryView) => call<void>("peers_save", { path, registry }),
  peersTestPlan: (path: string, vaultName: string, wifi: boolean, bluetooth: boolean, vpn: boolean, webdav: boolean, iroh: boolean) =>
    call<TransportDecision[]>("peers_test_plan", { path, vaultName, wifi, bluetooth, vpn, webdav, iroh }),
  vaultIsDecoy: () => call<boolean>("vault_is_decoy"),
  vaultCreateDecoy: (password: string) => call<string>("vault_create_decoy", { password }),
  vaultRemoveDecoy: () => call<boolean>("vault_remove_decoy"),
  defaultPeersPath: () => call<string>("default_peers_path_cmd"),
  syncServerStart: (port?: number) => call<SyncServerInfo>("sync_server_start", { port: port ?? null }),
  syncServerStop: () => call<void>("sync_server_stop"),
  syncServerStatus: () => call<SyncServerInfo | null>("sync_server_status"),
  syncPairingQr: (vaultUuid: string, vpnHost?: string | null) =>
    call<PairingInfo>("sync_pairing_qr", { vaultUuid, vpnHost: vpnHost ?? null }),
  webdavSyncVault: (url: string, username?: string, password?: string, remoteRel?: string) =>
    call<WebDavVaultOutcome>("webdav_sync_vault", { url, username: username ?? null, password: password ?? null, remoteRel: remoteRel ?? null }),
  webdavSyncMedia: (url: string, username?: string, password?: string, remoteDir?: string) =>
    call<WebDavMediaOutcome>("webdav_sync_media", { url, username: username ?? null, password: password ?? null, remoteDir: remoteDir ?? null }),
  btServerStart: (expectedClientFp: string) => call<BtServerInfo>("bt_server_start", { expectedClientFp }),
  btServerStop: () => call<void>("bt_server_stop"),
  btClientSync: (mac: string, expectedPeerFp: string, remoteVault?: string) =>
    call<string>("bt_client_sync", { mac, expectedPeerFp, remoteVault: remoteVault ?? null }),
  backupNow: (targetDir: string, maxCopies?: number) => call<BackupReport>("backup_now", { targetDir, maxCopies: maxCopies ?? null }),
  adbReverseEnable: (serial?: string) => call<string>("adb_reverse_enable", { serial: serial ?? null }),
  fileWatcherPoll: (folder: string) => call<string[]>("file_watcher_poll", { folder }),
  irohNodeInfo: () => call<IrohNodeInfo>("iroh_node_info"),
  irohNodeStart: () => call<IrohNodeInfo>("iroh_node_start"),
  irohNodeStop: () => call<void>("iroh_node_stop"),
  irohSyncVault: (peerNodeId: string, remoteVault?: string) =>
    call<string>("iroh_sync_vault", { peerNodeId, remoteVault: remoteVault ?? null }),
  agentsStatus: () => call<AgentsStatus>("agents_status"),
  agentsStart: () => call<AgentsStatus>("agents_start"),
  agentsStop: () => call<AgentsStatus>("agents_stop"),
};
