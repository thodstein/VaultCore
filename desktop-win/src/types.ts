export interface EntryView {
  uuid: string;
  group_uuid: string;
  group_path: string;
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  otp: string;
  entry_type: string;
  tags: string[];
  favorite: boolean;
  fields: Record<string, string>;
  created: string | null;
  modified: string | null;
  history_count: number;
}

export interface GroupView {
  uuid: string;
  parent_uuid: string | null;
  name: string;
  path: string;
}

export interface EntryPayload {
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  otp: string;
  entry_type: string;
  group_path: string[];
  tags: string[];
  favorite: boolean;
  extra: Record<string, string>;
}

export interface VaultInfo {
  version: string;
  cipher: string;
  kdf: string;
  entry_count: number;
  group_count: number;
  deleted_count: number;
  size_bytes: number;
}

export interface OcrCandidate {
  doc_type: string;
  confidence: string;
  title: string;
  entry_type: string;
  fields: Record<string, string>;
  warnings: string[];
}

export interface AuditFinding {
  uuid: string;
  title: string;
  reason: string;
}

export interface EntryHealth {
  uuid: string;
  title: string;
  score: number;
  base_score: number;
  reuse_count: number;
  expired: boolean;
  expires_in_days: number | null;
  details: string[];
}

export interface DuplicateGroup {
  key: string;
  entries: string[];
  reason: string;
}

export interface AuditReport {
  total_login_entries: number;
  weak: AuditFinding[];
  reused: { fingerprint: string; count: number; entries: string[] }[];
  old: AuditFinding[];
  score: number;
  health: EntryHealth[];
  expired: AuditFinding[];
  duplicates: DuplicateGroup[];
}

export interface ImportSummary {
  imported: number;
  skipped_duplicates: number;
  total_parsed: number;
  errors: string[];
}

export interface MediaItem {
  id: string;
  kind: string;
  original_size: number;
  file_size: number;
  created_at: number;
  album: string;
  tags: string[];
  has_preview: boolean;
}

export interface MediaLabels {
  id: string;
  album: string;
  tags: string[];
}

export interface AttachmentInfo {
  name: string;
  size: number;
}

export interface ScreenCapture {
  width: number;
  height: number;
  png_base64: string;
}

export interface EntryTemplate {
  id: string;
  title: string;
  description: string;
  entry_type: string;
  fields: Record<string, string>;
  tags: string[];
}

export interface YubikeyOtpInfo {
  public_id: string;
  modhex_valid: boolean;
  decrypted: boolean;
  private_id: string | null;
  use_counter: number | null;
  timestamp: number | null;
  session_counter: number | null;
  random_number: number | null;
  crc_ok: boolean;
}

export interface StorageStats {
  vault_dir: string;
  is_decoy: boolean;
  media_files: number;
  photo_files: number;
  video_files: number;
  photo_bytes: number;
  video_bytes: number;
  other_media_bytes: number;
  total_media_bytes: number;
  preview_files: number;
  preview_bytes: number;
  disk_available_bytes: number;
  quota_bytes: number | null;
}

export interface StreamInfo {
  url: string;
  token: string;
  port: number;
}

export interface PeerInfo {
  device_id: string;
  device_name: string;
  platform: string;
  enabled: boolean;
  selected: boolean;
  sync_media: boolean;
  sync_vaults: string[];
  transports: {
    lan_hosts: string[];
    lan_port: number;
    bt_mac?: string | null;
    vpn_host?: string | null;
    vpn_port?: number | null;
    iroh_node_id?: string | null;
  };
  last_sync_utc?: string | null;
  cert_sha256: string;
}

export interface PeerRegistryView {
  sync_mode: "all" | "selected";
  mobile_data_policy: {
    allow_kdbx_over_cellular: boolean;
    allow_media_over_cellular: boolean;
    allow_media_over_bluetooth: boolean;
  };
  peers: PeerInfo[];
  webdav_profiles: { id: string; name: string; url: string; enabled: boolean; sync_media: boolean; sync_vaults: string[] }[];
}

export interface TransportDecision {
  device_id: string;
  transport: string | null;
  media_transport: string | null;
  error: string | null;
}

export interface SyncServerInfo {
  running: boolean;
  port: number;
  cert_sha256: string;
  device_id: string;
  device_name: string;
  mdns_service: string;
  lan_hosts: string[];
}

export interface PairingInfo {
  token: string;
  qr_json: string;
  expires_in_sec: number;
}

export interface WebDavVaultOutcome {
  downloaded: boolean;
  merged: boolean;
  uploaded: boolean;
  etag: string | null;
}

export interface WebDavMediaOutcome {
  uploaded_blobs: number;
  downloaded_blobs: number;
  skipped_blobs: number;
  bytes_transferred: number;
}

export interface BackupReport {
  vault_copy: string | null;
  vault_copies_total: number;
  media_files_copied: number;
  media_files_skipped: number;
  media_bytes_copied: number;
  errors: string[];
}

export interface BtServerInfo {
  channel: number;
  service_uuid: string;
  secret_fingerprint: string;
}

export interface IrohNodeInfo {
  running: boolean;
  node_id: string;
}

export interface AgentKeyInfo {
  comment: string;
  algorithm: string;
  detail: string;
}

export interface AgentsStatus {
  running: boolean;
  sshPipe: string | null;
  gpgPipe: string | null;
  sshKeys: AgentKeyInfo[];
  gpgKeys: AgentKeyInfo[];
}

export type Theme = "light" | "dark" | "amoled";
export type Section = "all" | "favorites" | "recent" | "media" | "devices" | "audit" | "import" | "ocr" | "generator" | "settings";
