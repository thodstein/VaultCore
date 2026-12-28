//! Реестр доверенных устройств (`trusted_peers.json`), режимы «На все» / «По выбору»,
//! политика мобильного трафика и Smart Transport Fallback (Wi-Fi → Bluetooth → Мобильная сеть).

use crate::error::{CoreError, CoreResult};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Единый SPP Service UUID для Bluetooth RFCOMM.
pub const BT_SPP_SERVICE_UUID: &str = "a7e3c901-8b42-4d19-9f50-76a4b12e8c01";
/// Порт локального HTTPS/mTLS сервера синхронизации.
pub const DEFAULT_LAN_PORT: u16 = 18443;
/// Имя mDNS-сервиса.
pub const MDNS_SERVICE: &str = "_vaultcore._tcp.local.";

/// Режим выбора целевых устройств.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    #[default]
    All,
    Selected,
}

/// Политика мобильного трафика и Bluetooth для медиа.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileDataPolicy {
    #[serde(default = "default_true")]
    pub allow_kdbx_over_cellular: bool,
    #[serde(default)]
    pub allow_media_over_cellular: bool,
    #[serde(default)]
    pub allow_media_over_bluetooth: bool,
}

fn default_true() -> bool {
    true
}

impl Default for MobileDataPolicy {
    fn default() -> Self {
        Self {
            allow_kdbx_over_cellular: true,
            allow_media_over_cellular: false,
            allow_media_over_bluetooth: false,
        }
    }
}

/// Сетевые адреса устройства по транспортам.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerTransports {
    #[serde(default)]
    pub lan_hosts: Vec<String>,
    #[serde(default = "default_port")]
    pub lan_port: u16,
    #[serde(default)]
    pub bt_mac: Option<String>,
    #[serde(default)]
    pub vpn_host: Option<String>,
    #[serde(default = "default_port_opt")]
    pub vpn_port: Option<u16>,
    #[serde(default)]
    pub iroh_node_id: Option<String>,
}

fn default_port() -> u16 {
    DEFAULT_LAN_PORT
}

fn default_port_opt() -> Option<u16> {
    Some(DEFAULT_LAN_PORT)
}

impl Default for PeerTransports {
    fn default() -> Self {
        Self {
            lan_hosts: Vec::new(),
            lan_port: DEFAULT_LAN_PORT,
            bt_mac: None,
            vpn_host: None,
            vpn_port: Some(DEFAULT_LAN_PORT),
            iroh_node_id: None,
        }
    }
}

/// Доверенное устройство.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedPeer {
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    #[serde(default)]
    pub cert_sha256: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub selected: bool,
    #[serde(default)]
    pub transports: PeerTransports,
    #[serde(default)]
    pub sync_vaults: Vec<String>,
    #[serde(default)]
    pub sync_media: bool,
    #[serde(default)]
    pub last_sync_utc: Option<String>,
    #[serde(default)]
    pub allowed_transports: Vec<TransportKind>,
}

/// Профиль WebDAV (асинхронная синхронизация через облако/роутер).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebDavProfile {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub sync_vaults: Vec<String>,
    #[serde(default)]
    pub sync_media: bool,
}

/// Транспорт синхронизации.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportKind {
    Wifi,
    Bluetooth,
    MobileVpn,
    WebDav,
    P2pQuic,
    UsbAdb,
    FileWatcher,
    UsbOtg,
}

impl TransportKind {
    /// Приоритет Smart Transport Fallback (меньше — быстрее/предпочтительнее).
    pub fn priority(&self) -> u8 {
        match self {
            TransportKind::Wifi => 1,
            TransportKind::Bluetooth => 2,
            TransportKind::MobileVpn => 3,
            TransportKind::WebDav => 4,
            TransportKind::P2pQuic => 5,
            TransportKind::UsbAdb => 6,
            TransportKind::FileWatcher => 7,
            TransportKind::UsbOtg => 8,
        }
    }

    /// Является ли транспорт «мобильным» (трафик 4G/5G/интернет).
    pub fn is_cellular(&self) -> bool {
        matches!(
            self,
            TransportKind::MobileVpn | TransportKind::WebDav | TransportKind::P2pQuic
        )
    }
}

/// Доступность транспортов в текущий момент (результат обнаружения).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TransportReachability {
    #[serde(default)]
    pub wifi: bool,
    #[serde(default)]
    pub bluetooth: bool,
    #[serde(default)]
    pub vpn: bool,
    #[serde(default)]
    pub webdav: bool,
    #[serde(default)]
    pub iroh: bool,
}

/// Корневой документ `trusted_peers.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRegistry {
    #[serde(default)]
    pub sync_mode: SyncMode,
    #[serde(default)]
    pub mobile_data_policy: MobileDataPolicy,
    #[serde(default)]
    pub peers: Vec<TrustedPeer>,
    #[serde(default)]
    pub webdav_profiles: Vec<WebDavProfile>,
}

impl Default for PeerRegistry {
    fn default() -> Self {
        Self {
            sync_mode: SyncMode::All,
            mobile_data_policy: MobileDataPolicy::default(),
            peers: Vec::new(),
            webdav_profiles: Vec::new(),
        }
    }
}

impl PeerRegistry {
    pub fn load(path: impl AsRef<Path>) -> CoreResult<Self> {
        let p = path.as_ref();
        if !p.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(p)?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn save(&self, path: impl AsRef<Path>) -> CoreResult<()> {
        let raw = serde_json::to_string_pretty(self)?;
        let p = path.as_ref();
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let tmp = p.with_extension("json.tmp");
        std::fs::write(&tmp, raw)?;
        crate::crypto::atomic_replace(&tmp, p)?;
        Ok(())
    }

    /// Добавить или обновить устройство (по `device_id`).
    pub fn upsert_peer(&mut self, peer: TrustedPeer) {
        if let Some(existing) = self
            .peers
            .iter_mut()
            .find(|p| p.device_id == peer.device_id)
        {
            *existing = peer;
        } else {
            self.peers.push(peer);
        }
    }

    /// Удалить устройство из реестра.
    pub fn remove_peer(&mut self, device_id: &str) -> bool {
        let before = self.peers.len();
        self.peers.retain(|p| p.device_id != device_id);
        self.peers.len() != before
    }

    /// Переключить режим «На все устройства» / «По выбору».
    pub fn set_sync_mode(&mut self, mode: SyncMode) {
        self.sync_mode = mode;
    }

    /// Отметить устройство выбранным/невыбранным.
    pub fn set_peer_selected(&mut self, device_id: &str, selected: bool) -> CoreResult<()> {
        let peer = self
            .peers
            .iter_mut()
            .find(|p| p.device_id == device_id)
            .ok_or_else(|| CoreError::NotFound(format!("устройство {device_id}")))?;
        peer.selected = selected;
        Ok(())
    }

    /// Включить/выключить устройство.
    pub fn set_peer_enabled(&mut self, device_id: &str, enabled: bool) -> CoreResult<()> {
        let peer = self
            .peers
            .iter_mut()
            .find(|p| p.device_id == device_id)
            .ok_or_else(|| CoreError::NotFound(format!("устройство {device_id}")))?;
        peer.enabled = enabled;
        Ok(())
    }

    /// Индивидуальные правила устройства: какие базы и медиа синхронизировать.
    pub fn set_peer_rules(
        &mut self,
        device_id: &str,
        sync_vaults: Vec<String>,
        sync_media: bool,
        allowed_transports: Option<Vec<TransportKind>>,
    ) -> CoreResult<()> {
        let peer = self
            .peers
            .iter_mut()
            .find(|p| p.device_id == device_id)
            .ok_or_else(|| CoreError::NotFound(format!("устройство {device_id}")))?;
        peer.sync_vaults = sync_vaults;
        peer.sync_media = sync_media;
        if let Some(t) = allowed_transports {
            peer.allowed_transports = t;
        }
        Ok(())
    }

    /// Обновить время последней синхронизации.
    pub fn touch_last_sync(&mut self, device_id: &str, utc_iso: &str) -> CoreResult<()> {
        let peer = self
            .peers
            .iter_mut()
            .find(|p| p.device_id == device_id)
            .ok_or_else(|| CoreError::NotFound(format!("устройство {device_id}")))?;
        peer.last_sync_utc = Some(utc_iso.to_string());
        Ok(())
    }

    /// Целевые устройства для текущего режима: `enabled && (mode == All || selected)`.
    pub fn effective_peers(&self) -> Vec<&TrustedPeer> {
        self.peers
            .iter()
            .filter(|p| p.enabled && (self.sync_mode == SyncMode::All || p.selected))
            .collect()
    }

    /// Учитывает ли устройство данную базу (пустой список = все базы).
    pub fn peer_syncs_vault(peer: &TrustedPeer, vault_name: &str) -> bool {
        peer.sync_vaults.is_empty() || peer.sync_vaults.iter().any(|v| v == vault_name)
    }

    /// Разрешён ли транспорт для устройства.
    pub fn transport_allowed(peer: &TrustedPeer, transport: TransportKind) -> bool {
        peer.allowed_transports.is_empty() || peer.allowed_transports.contains(&transport)
    }

    /// Smart Transport Fallback: выбрать самый быстрый доступный канал для устройства.
    ///
    /// Приоритет: Wi-Fi → Bluetooth → Мобильная сеть (VPN → WebDAV → P2P QUIC).
    /// Для медиа на Bluetooth/мобильной сети требуется явное разрешение политики.
    pub fn select_transport(
        &self,
        peer: &TrustedPeer,
        forced: Option<TransportKind>,
        want_media: bool,
        reach: TransportReachability,
    ) -> CoreResult<TransportKind> {
        if let Some(t) = forced {
            if !Self::transport_allowed(peer, t) {
                return Err(CoreError::InvalidFormat(format!(
                    "транспорт {t:?} запрещён для устройства {}",
                    peer.device_id
                )));
            }
            if want_media {
                match t {
                    TransportKind::Bluetooth
                        if !self.mobile_data_policy.allow_media_over_bluetooth =>
                    {
                        return Err(CoreError::InvalidFormat(
                            "медиа по Bluetooth запрещено политикой (нужно подтверждение)".into(),
                        ));
                    }
                    x if x.is_cellular() && !self.mobile_data_policy.allow_media_over_cellular => {
                        return Err(CoreError::InvalidFormat(
                            "медиа по мобильной сети запрещено политикой".into(),
                        ));
                    }
                    _ => {}
                }
            }
            if !self.transport_reachable(peer, t, reach) {
                return Err(CoreError::NotFound(format!("транспорт {t:?} недоступен")));
            }
            return Ok(t);
        }

        // 1. Wi-Fi
        if Self::transport_allowed(peer, TransportKind::Wifi)
            && reach.wifi
            && !peer.transports.lan_hosts.is_empty()
        {
            return Ok(TransportKind::Wifi);
        }
        // 2. Bluetooth
        let bt_media_ok = !want_media || self.mobile_data_policy.allow_media_over_bluetooth;
        if Self::transport_allowed(peer, TransportKind::Bluetooth)
            && reach.bluetooth
            && peer.transports.bt_mac.is_some()
            && bt_media_ok
        {
            return Ok(TransportKind::Bluetooth);
        }
        // 3. Мобильная сеть (для медиа — только при разрешении)
        let cellular_media_ok = !want_media || self.mobile_data_policy.allow_media_over_cellular;
        if cellular_media_ok {
            if Self::transport_allowed(peer, TransportKind::MobileVpn)
                && reach.vpn
                && peer.transports.vpn_host.is_some()
            {
                return Ok(TransportKind::MobileVpn);
            }
            let webdav_ok = self
                .webdav_profiles
                .iter()
                .any(|p| p.enabled && (!want_media || p.sync_media) && !p.url.is_empty());
            if Self::transport_allowed(peer, TransportKind::WebDav) && reach.webdav && webdav_ok {
                return Ok(TransportKind::WebDav);
            }
            if Self::transport_allowed(peer, TransportKind::P2pQuic)
                && reach.iroh
                && peer.transports.iroh_node_id.is_some()
            {
                return Ok(TransportKind::P2pQuic);
            }
        }
        Err(CoreError::NotFound(format!(
            "нет доступного транспорта для {} (media={want_media})",
            peer.device_id
        )))
    }

    fn transport_reachable(
        &self,
        peer: &TrustedPeer,
        t: TransportKind,
        reach: TransportReachability,
    ) -> bool {
        match t {
            TransportKind::Wifi => reach.wifi && !peer.transports.lan_hosts.is_empty(),
            TransportKind::Bluetooth => reach.bluetooth && peer.transports.bt_mac.is_some(),
            TransportKind::MobileVpn => reach.vpn && peer.transports.vpn_host.is_some(),
            TransportKind::WebDav => {
                reach.webdav
                    && self
                        .webdav_profiles
                        .iter()
                        .any(|p| p.enabled && !p.url.is_empty())
            }
            TransportKind::P2pQuic => reach.iroh && peer.transports.iroh_node_id.is_some(),
            TransportKind::UsbAdb | TransportKind::FileWatcher | TransportKind::UsbOtg => true,
        }
    }

    /// Готовая матрица «что синхронизировать» для всех эффективных устройств.
    pub fn build_plan(&self, reach: TransportReachability, vault_name: &str) -> Vec<PeerSyncPlan> {
        let mut plans = Vec::new();
        for peer in self.effective_peers() {
            if !Self::peer_syncs_vault(peer, vault_name) {
                continue;
            }
            let transport = self.select_transport(peer, None, false, reach).ok();
            let media_transport = if peer.sync_media {
                self.select_transport(peer, None, true, reach).ok()
            } else {
                None
            };
            plans.push(PeerSyncPlan {
                device_id: peer.device_id.clone(),
                device_name: peer.device_name.clone(),
                kdbx_transport: transport,
                media_transport,
                want_media: peer.sync_media,
            });
        }
        plans
    }
}

/// План синхронизации одного устройства.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerSyncPlan {
    pub device_id: String,
    pub device_name: String,
    pub kdbx_transport: Option<TransportKind>,
    pub media_transport: Option<TransportKind>,
    pub want_media: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(id: &str) -> TrustedPeer {
        TrustedPeer {
            device_id: id.into(),
            device_name: format!("Device {id}"),
            platform: "windows".into(),
            cert_sha256: "ab".repeat(32),
            enabled: true,
            selected: true,
            transports: PeerTransports {
                lan_hosts: vec!["192.168.1.10".into()],
                bt_mac: Some("AA:BB:CC:DD:EE:FF".into()),
                vpn_host: Some("10.8.0.2".into()),
                ..Default::default()
            },
            sync_vaults: vec![],
            sync_media: true,
            last_sync_utc: None,
            allowed_transports: vec![],
        }
    }

    #[test]
    fn defaults_match_protocol() {
        let p = MobileDataPolicy::default();
        assert!(p.allow_kdbx_over_cellular);
        assert!(!p.allow_media_over_cellular);
        assert!(!p.allow_media_over_bluetooth);
        let r = PeerRegistry::default();
        assert_eq!(r.sync_mode, SyncMode::All);
    }

    #[test]
    fn smart_fallback_prefers_wifi_then_bt_then_cellular() {
        let reg = PeerRegistry::default();
        let p = peer("pc");
        let all = TransportReachability {
            wifi: true,
            bluetooth: true,
            vpn: true,
            webdav: true,
            iroh: true,
        };
        assert_eq!(
            reg.select_transport(&p, None, false, all).unwrap(),
            TransportKind::Wifi
        );
        let no_wifi = TransportReachability { wifi: false, ..all };
        assert_eq!(
            reg.select_transport(&p, None, false, no_wifi).unwrap(),
            TransportKind::Bluetooth
        );
        let bt_only = TransportReachability {
            wifi: false,
            bluetooth: true,
            vpn: false,
            webdav: false,
            iroh: false,
        };
        assert_eq!(
            reg.select_transport(&p, None, false, bt_only).unwrap(),
            TransportKind::Bluetooth
        );
        let cellular = TransportReachability {
            wifi: false,
            bluetooth: false,
            vpn: true,
            webdav: false,
            iroh: false,
        };
        assert_eq!(
            reg.select_transport(&p, None, false, cellular).unwrap(),
            TransportKind::MobileVpn
        );
        let none = TransportReachability::default();
        assert!(reg.select_transport(&p, None, false, none).is_err());
    }

    #[test]
    fn media_over_bt_and_cellular_blocked_by_default() {
        let reg = PeerRegistry::default();
        let p = peer("pc");
        let bt_only = TransportReachability {
            bluetooth: true,
            ..Default::default()
        };
        // KDBX по BT — можно.
        assert_eq!(
            reg.select_transport(&p, None, false, bt_only).unwrap(),
            TransportKind::Bluetooth
        );
        // Медиа по BT без разрешения — нельзя.
        assert!(reg.select_transport(&p, None, true, bt_only).is_err());
        // Принудительный выбор медиа по BT — ошибка политики.
        assert!(reg
            .select_transport(&p, Some(TransportKind::Bluetooth), true, bt_only)
            .is_err());

        let vpn_only = TransportReachability {
            vpn: true,
            ..Default::default()
        };
        assert_eq!(
            reg.select_transport(&p, None, false, vpn_only).unwrap(),
            TransportKind::MobileVpn
        );
        assert!(reg.select_transport(&p, None, true, vpn_only).is_err());
        assert!(reg
            .select_transport(&p, Some(TransportKind::MobileVpn), true, vpn_only)
            .is_err());

        // После включения тумблеров — можно.
        let mut reg2 = reg.clone();
        reg2.mobile_data_policy.allow_media_over_cellular = true;
        reg2.mobile_data_policy.allow_media_over_bluetooth = true;
        assert_eq!(
            reg2.select_transport(&p, None, true, bt_only).unwrap(),
            TransportKind::Bluetooth
        );
        assert_eq!(
            reg2.select_transport(&p, None, true, vpn_only).unwrap(),
            TransportKind::MobileVpn
        );
    }

    #[test]
    fn all_vs_selected_modes_and_rules() {
        let mut reg = PeerRegistry::default();
        reg.upsert_peer(peer("phone1"));
        reg.upsert_peer(peer("phone2"));
        reg.upsert_peer(peer("laptop"));
        reg.set_peer_enabled("phone2", false).unwrap();

        // Режим All: все включённые.
        assert_eq!(reg.effective_peers().len(), 2);

        // Режим Selected: только отмеченные.
        reg.set_sync_mode(SyncMode::Selected);
        reg.set_peer_selected("phone1", false).unwrap();
        let ids: Vec<_> = reg
            .effective_peers()
            .iter()
            .map(|p| p.device_id.clone())
            .collect();
        assert_eq!(ids, vec!["laptop".to_string()]);

        // Индивидуальные правила: только work.kdbx, медиа выключено.
        reg.set_peer_rules(
            "laptop",
            vec!["work.kdbx".into()],
            false,
            Some(vec![TransportKind::Wifi]),
        )
        .unwrap();
        let lp = reg.effective_peers()[0].clone();
        assert!(!PeerRegistry::peer_syncs_vault(&lp, "personal.kdbx"));
        assert!(PeerRegistry::peer_syncs_vault(&lp, "work.kdbx"));
        assert!(!lp.sync_media);
        let bt_only = TransportReachability {
            bluetooth: true,
            ..Default::default()
        };
        // Разрешён только Wi-Fi — Bluetooth недоступен для этого пира.
        assert!(reg.select_transport(&lp, None, false, bt_only).is_err());
    }

    #[test]
    fn webdav_profile_fallback_and_json_roundtrip() {
        let mut reg = PeerRegistry::default();
        let mut p = peer("pc");
        p.transports.vpn_host = None;
        reg.upsert_peer(p);
        reg.webdav_profiles.push(WebDavProfile {
            id: "home-dav".into(),
            name: "Домашний роутер".into(),
            url: "https://dav.example.org/vaultcore/".into(),
            enabled: true,
            sync_vaults: vec!["personal.kdbx".into()],
            sync_media: false,
        });
        let dav = TransportReachability {
            webdav: true,
            ..Default::default()
        };
        let peer_ref = &reg.peers[0];
        assert_eq!(
            reg.select_transport(peer_ref, None, false, dav).unwrap(),
            TransportKind::WebDav
        );
        // Медиа через WebDAV запрещено, т.к. sync_media=false и политика выключена.
        assert!(reg.select_transport(peer_ref, None, true, dav).is_err());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trusted_peers.json");
        reg.save(&path).unwrap();
        let loaded = PeerRegistry::load(&path).unwrap();
        assert_eq!(reg, loaded);
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("\"sync_mode\""));
        assert!(raw.contains("allow_media_over_cellular"));
    }

    #[test]
    fn plan_excludes_media_when_transport_not_allowed() {
        let mut reg = PeerRegistry::default();
        reg.upsert_peer(peer("phone"));
        let bt_only = TransportReachability {
            bluetooth: true,
            ..Default::default()
        };
        let plan = reg.build_plan(bt_only, "personal.kdbx");
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].kdbx_transport, Some(TransportKind::Bluetooth));
        assert_eq!(plan[0].media_transport, None);
        assert!(plan[0].want_media);
    }
}
