import { invoke } from "@tauri-apps/api/core";
import type {
  AuditReport,
  EntryPayload,
  EntryView,
  GroupView,
  ImportSummary,
  MediaItem,
  OcrCandidate,
  PeerRegistryView,
  StorageStats,
  StreamInfo,
  TransportDecision,
  VaultInfo,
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
  ocrImage: (base64Image: string) => call<{ text: string; candidates: OcrCandidate[] }>("ocr_image", { base64Image }),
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
  mediaStats: () => call<StorageStats>("media_stats"),
  mediaClearPreviews: () => call<number>("media_clear_previews"),
  mediaStreamStart: (id: string) => call<StreamInfo>("media_stream_start", { id }),
  mediaStreamStop: () => call<void>("media_stream_stop"),
  mediaExport: (id: string, destPath: string) => call<void>("media_export", { id, destPath }),
  mediaRemove: (id: string) => call<void>("media_remove", { id }),
  peersLoad: (path: string) => call<PeerRegistryView>("peers_load", { path }),
  peersSave: (path: string, registry: PeerRegistryView) => call<void>("peers_save", { path, registry }),
  peersTestPlan: (path: string, vaultName: string, wifi: boolean, bluetooth: boolean, vpn: boolean, webdav: boolean, iroh: boolean) =>
    call<TransportDecision[]>("peers_test_plan", { path, vaultName, wifi, bluetooth, vpn, webdav, iroh }),
};
