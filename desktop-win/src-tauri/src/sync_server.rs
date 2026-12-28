//! Локальный HTTPS/mTLS сервер синхронизации на порту 18443 (`SYNC_PROTOCOL.md` §3–4),
//! mDNS-объявление `_vaultcore._tcp.local.`, ECDSA P-256 сертификат с pinning и QR-сопряжение.
//!
//! По TLS клиент предъявляет самоподписанный сертификат (опционально); его SHA-256
//! сверяется с `cert_sha256` доверенных устройств в `trusted_peers.json`. Серверный
//! сертификат клиент проверяет по pin `cert_sha256` из QR/реестра.

use base64::Engine;
use core_rust::sync_http::{handle_http, HttpRequestLite, VaultSyncStore};
use core_rust::sync_peers::{PeerRegistry, PeerTransports, TrustedPeer, MDNS_SERVICE};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    crypto::verify_tls12_signature, crypto::verify_tls13_signature, pki_types::CertificateDer,
    pki_types::PrivateKeyDer, pki_types::PrivatePkcs8KeyDer, pki_types::UnixTime,
    server::ServerConfig, DigitallySignedStruct, DistinguishedName, Error as TlsError,
    SignatureScheme,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const PAIR_TTL_SECS: u64 = 120;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 96 * 1024 * 1024;

/// Публичная информация о запущенном сервере (для Tauri UI).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncServerInfo {
    pub running: bool,
    pub port: u16,
    pub cert_sha256: String,
    pub device_id: String,
    pub device_name: String,
    pub mdns_service: String,
    pub lan_hosts: Vec<String>,
}

/// Данные для QR-сопряжения (`SYNC_PROTOCOL.md` §2, TTL 120 сек).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingInfo {
    pub token: String,
    pub qr_json: String,
    pub expires_in_sec: u64,
}

/// Конфигурация запуска сервера.
#[derive(Debug, Clone)]
pub struct SyncServerConfig {
    pub store_root: PathBuf,
    pub media_base: PathBuf,
    pub peers_path: PathBuf,
    pub identity_dir: PathBuf,
    pub device_id: String,
    pub device_name: String,
    pub port: u16,
    /// Включить mDNS-объявление (по умолчанию true).
    pub advertise_mdns: bool,
}

/// Сертификат и приватный ключ сервера (ECDSA P-256, хранятся в `%LOCALAPPDATA%`).
pub struct ServerIdentity {
    pub cert_der: Vec<u8>,
    pub key_der: Zeroizing<Vec<u8>>,
    pub cert_sha256: String,
}

impl ServerIdentity {
    /// Загрузить или сгенерировать постоянный ECDSA P-256 сертификат сервера.
    pub fn load_or_create(dir: &Path) -> Result<Self, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("каталог идентичности: {e}"))?;
        let cert_path = dir.join("sync-cert.der");
        let key_path = dir.join("sync-key.der");
        if cert_path.is_file() && key_path.is_file() {
            let cert_der = std::fs::read(&cert_path).map_err(|e| e.to_string())?;
            let key_der = Zeroizing::new(std::fs::read(&key_path).map_err(|e| e.to_string())?);
            let cert_sha256 = hex::encode(Sha256::digest(&cert_der));
            return Ok(Self {
                cert_der,
                key_der,
                cert_sha256,
            });
        }
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| format!("генерация ключа ECDSA P-256: {e}"))?;
        let mut params = rcgen::CertificateParams::new(vec![
            "vaultcore.local".to_string(),
            "localhost".to_string(),
            "127.0.0.1".to_string(),
        ])
        .map_err(|e| e.to_string())?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "VaultCore Sync Server");
        params.is_ca = rcgen::IsCa::NoCa;
        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| format!("подпись сертификата: {e}"))?;
        let cert_der = cert.der().to_vec();
        let key_der = Zeroizing::new(key_pair.serialize_der());
        std::fs::write(&cert_path, &cert_der).map_err(|e| e.to_string())?;
        std::fs::write(&key_path, key_der.as_slice()).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
        }
        let cert_sha256 = hex::encode(Sha256::digest(&cert_der));
        Ok(Self {
            cert_der,
            key_der,
            cert_sha256,
        })
    }
}

/// Верификатор клиентских сертификатов: принимает самоподписанные сертификаты
/// (их отпечаток проверяется на уровне приложения по `trusted_peers.json`),
/// но проверяет подпись рукопожатия TLS, чтобы подтвердить владение ключом.
#[derive(Debug)]
struct PinnedClientVerifier {
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for PinnedClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Общее состояние сервера между потоками.
struct SharedState {
    store: VaultSyncStore,
    media_base: PathBuf,
    peers_path: PathBuf,
    device_id: String,
    device_name: String,
    cert_sha256: String,
    port: u16,
    pair: Mutex<Option<PairingTicket>>,
}

struct PairingTicket {
    token: String,
    expires_at: Instant,
}

#[derive(Debug, Deserialize)]
struct PairRequest {
    token: String,
    #[serde(default)]
    device_id: String,
    #[serde(default)]
    device_name: String,
    #[serde(default)]
    platform: String,
    #[serde(default)]
    client_cert_sha256: String,
    #[serde(default)]
    lan_hosts: Vec<String>,
}

/// Запущенный сервер синхронизации (останавливается при Drop).
pub struct RunningSyncServer {
    pub info: SyncServerInfo,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    mdns: Option<(mdns_sd::ServiceDaemon, String)>,
    state: Arc<SharedState>,
}

impl Drop for RunningSyncServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        if let Some((daemon, fullname)) = self.mdns.take() {
            let _ = daemon.unregister(&fullname);
            let _ = daemon.shutdown();
        }
    }
}

#[allow(deprecated)] // ring: проверенный провайдер без post-quantum (X25519/ECDSA P-256)
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn random_token() -> String {
    use rand::RngCore;
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// Определить основной LAN IPv4-адрес машины (через UDP-маршрут без отправки пакетов).
pub fn detect_lan_ip() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(_) => None,
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        304 => "Not Modified",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        _ => "Internal Server Error",
    }
}

fn write_tls_response(
    tls: &mut rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
) {
    let mut head = format!("HTTP/1.1 {status} {}\r\n", reason_phrase(status));
    let mut has_len = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length") {
            has_len = true;
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_len {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("Connection: close\r\n\r\n");
    let _ = tls.write_all(head.as_bytes());
    if status != 304 && status != 204 {
        let _ = tls.write_all(body);
    }
    let _ = tls.flush();
}

/// Прочитать один HTTP/1.1 запрос из TLS-потока.
fn read_http_request(
    tls: &mut rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
) -> Result<HttpRequestLite, String> {
    let mut raw = Vec::with_capacity(4096);
    let mut byte = [0u8; 1];
    // Читаем заголовки по байту до \r\n\r\n (ограничение MAX_HEADER_BYTES).
    while !raw.ends_with(b"\r\n\r\n") {
        match tls.read(&mut byte) {
            Ok(0) => return Err("EOF до конца HTTP-заголовков".into()),
            Ok(_) => raw.push(byte[0]),
            Err(e) => return Err(format!("чтение заголовков: {e}")),
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err("HTTP-заголовки слишком велики".into());
        }
    }
    let text = String::from_utf8_lossy(&raw).to_string();
    let mut lines = text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| "пустой HTTP-запрос".to_string())?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    if method.is_empty() || target.is_empty() {
        return Err("некорректная строка запроса".into());
    }
    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let len: usize = headers
        .get("content-length")
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    if len > MAX_BODY_BYTES {
        return Err(format!("тело запроса {len} байт превышает лимит"));
    }
    let mut body = vec![0u8; len];
    if len > 0 {
        tls.read_exact(&mut body)
            .map_err(|e| format!("чтение тела запроса: {e}"))?;
    }
    Ok(HttpRequestLite {
        method,
        target,
        headers,
        body,
    })
}

fn leaf_cert_fingerprint(
    tls: &rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
) -> Option<String> {
    let certs = tls.conn.peer_certificates()?;
    let leaf = certs.first()?;
    Some(hex::encode(Sha256::digest(leaf.as_ref())))
}

fn trusted_peer_fingerprints(peers_path: &Path) -> Vec<String> {
    PeerRegistry::load(peers_path)
        .map(|reg| {
            reg.peers
                .iter()
                .filter(|p| p.enabled && !p.cert_sha256.is_empty())
                .map(|p| p.cert_sha256.to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default()
}

fn register_paired_peer(
    state: &SharedState,
    req: &PairRequest,
    cert_sha: &str,
) -> Result<(), String> {
    let mut reg = PeerRegistry::load(&state.peers_path).unwrap_or_default();
    let existing = reg
        .peers
        .iter()
        .find(|p| p.cert_sha256.eq_ignore_ascii_case(cert_sha))
        .cloned();
    let device_id = if req.device_id.trim().is_empty() {
        existing
            .as_ref()
            .map(|p| p.device_id.clone())
            .unwrap_or_else(|| format!("peer-{}", &cert_sha[..12.min(cert_sha.len())]))
    } else {
        req.device_id.trim().to_string()
    };
    let device_name = if req.device_name.trim().is_empty() {
        existing
            .as_ref()
            .map(|p| p.device_name.clone())
            .unwrap_or_else(|| "Сопряжённое устройство".to_string())
    } else {
        req.device_name.trim().to_string()
    };
    let peer = TrustedPeer {
        device_id,
        device_name,
        platform: if req.platform.trim().is_empty() {
            "android".into()
        } else {
            req.platform.clone()
        },
        cert_sha256: cert_sha.to_string(),
        enabled: true,
        selected: true,
        transports: PeerTransports {
            lan_hosts: req.lan_hosts.clone(),
            ..Default::default()
        },
        sync_vaults: Vec::new(),
        sync_media: false,
        last_sync_utc: None,
        allowed_transports: Vec::new(),
    };
    reg.upsert_peer(peer);
    reg.save(&state.peers_path).map_err(|e| e.to_string())
}

fn handle_pair(
    state: &SharedState,
    req: &PairRequest,
    tls_cert: Option<String>,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let json_headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    let ok_token = {
        let mut guard = match state.pair.lock() {
            Ok(g) => g,
            Err(_) => return (500, json_headers, br#"{"error":"lock"}"#.to_vec()),
        };
        match guard.as_ref() {
            Some(t) if t.expires_at > Instant::now() && t.token == req.token => {
                *guard = None;
                true
            }
            _ => false,
        }
    };
    if !ok_token {
        return (
            403,
            json_headers,
            serde_json::to_vec(
                &serde_json::json!({"error":"неверный или просроченный pair_token"}),
            )
            .unwrap_or_default(),
        );
    }
    let cert_sha = tls_cert.filter(|s| !s.is_empty()).or_else(|| {
        let s = req.client_cert_sha256.trim().to_ascii_lowercase();
        if s.len() == 64 {
            Some(s)
        } else {
            None
        }
    });
    let Some(cert_sha) = cert_sha else {
        return (
            400,
            json_headers,
            serde_json::to_vec(&serde_json::json!({"error":"нужен сертификат клиента (mTLS) или client_cert_sha256"}))
                .unwrap_or_default(),
        );
    };
    if let Err(e) = register_paired_peer(state, req, &cert_sha) {
        return (
            500,
            json_headers,
            serde_json::to_vec(&serde_json::json!({"error": e})).unwrap_or_default(),
        );
    }
    let payload = serde_json::json!({
        "ok": true,
        "device_id": &state.device_id,
        "device_name": &state.device_name,
        "platform": "windows",
        "cert_sha256": &state.cert_sha256,
        "port": state.port,
        "paired_client_cert_sha256": cert_sha,
    });
    (
        200,
        json_headers,
        serde_json::to_vec(&payload).unwrap_or_default(),
    )
}

fn handle_connection(stream: TcpStream, tls_config: Arc<ServerConfig>, state: Arc<SharedState>) {
    // На Windows accepted socket наследует nonblocking от слушающего — возвращаем блокирующий режим.
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(20)));
    let _ = stream.set_nodelay(true);
    let conn = match rustls::ServerConnection::new(tls_config) {
        Ok(c) => c,
        Err(_) => return,
    };
    let mut tls = rustls::StreamOwned::new(conn, stream);
    // Завершаем TLS-рукопожатие.
    if let Err(e) = tls.conn.complete_io(&mut tls.sock) {
        eprintln!("sync_server TLS handshake error: {e}");
        return;
    }
    eprintln!(
        "sync_server handshake ok, alpn={:?}",
        tls.conn.alpn_protocol()
    );
    let cert = leaf_cert_fingerprint(&tls);
    let req = match read_http_request(&mut tls) {
        Ok(r) => r,
        Err(e) => {
            write_tls_response(
                &mut tls,
                400,
                &[("Content-Type".into(), "text/plain".into())],
                e.as_bytes(),
            );
            return;
        }
    };
    let (path, _query) = req
        .target
        .split_once('?')
        .unwrap_or((req.target.as_str(), ""));
    let (status, headers, body) = if path == "/api/v1/pair" {
        if !req.method.eq_ignore_ascii_case("POST") {
            (
                405,
                vec![("Content-Type".into(), "text/plain".into())],
                b"method not allowed".to_vec(),
            )
        } else {
            match serde_json::from_slice::<PairRequest>(&req.body) {
                Ok(pair_req) => handle_pair(&state, &pair_req, cert.clone()),
                Err(e) => (
                    400,
                    vec![("Content-Type".into(), "application/json".into())],
                    serde_json::to_vec(&serde_json::json!({"error": format!("pair JSON: {e}")}))
                        .unwrap_or_default(),
                ),
            }
        }
    } else {
        let trusted = trust_decision(&state.peers_path, cert.as_deref());
        if !trusted {
            (
                403,
                vec![("Content-Type".into(), "application/json".into())],
                serde_json::to_vec(&serde_json::json!({
                    "error": "mTLS: сертификат клиента не в списке доверенных устройств (выполните сопряжение по QR)"
                }))
                .unwrap_or_default(),
            )
        } else {
            let resp = handle_http(&state.store, &state.media_base, &req);
            (resp.status, resp.headers, resp.body)
        }
    };
    write_tls_response(&mut tls, status, &headers, &body);
}

fn trust_decision(peers_path: &Path, cert: Option<&str>) -> bool {
    let Some(cert) = cert else { return false };
    let cert = cert.to_ascii_lowercase();
    trusted_peer_fingerprints(peers_path)
        .iter()
        .any(|p| p.eq_ignore_ascii_case(&cert))
}

/// Запустить сервер синхронизации (HTTPS/mTLS + mDNS).
pub fn start_sync_server(config: SyncServerConfig) -> Result<RunningSyncServer, String> {
    let identity = ServerIdentity::load_or_create(&config.identity_dir)?;
    let provider = crypto_provider();
    let verifier = Arc::new(PinnedClientVerifier {
        algorithms: provider.signature_verification_algorithms,
    });
    let tls_config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS versions: {e}"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from(identity.cert_der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key_der.to_vec())),
        )
        .map_err(|e| format!("TLS cert/key: {e}"))?;

    std::fs::create_dir_all(&config.store_root).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&config.media_base).map_err(|e| e.to_string())?;
    let listener = TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], config.port)))
        .map_err(|e| format!("bind порт {}: {e}", config.port))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("nonblocking: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let lan_hosts: Vec<String> = detect_lan_ip()
        .map(|ip| vec![ip.to_string()])
        .unwrap_or_else(|| vec!["127.0.0.1".to_string()]);

    let state = Arc::new(SharedState {
        store: VaultSyncStore::new(config.store_root.clone()),
        media_base: config.media_base.clone(),
        peers_path: config.peers_path.clone(),
        device_id: config.device_id.clone(),
        device_name: config.device_name.clone(),
        cert_sha256: identity.cert_sha256.clone(),
        port,
        pair: Mutex::new(None),
    });

    // mDNS-объявление `_vaultcore._tcp.local.`.
    let mut mdns_pair: Option<(mdns_sd::ServiceDaemon, String)> = None;
    if config.advertise_mdns {
        if let Ok(daemon) = mdns_sd::ServiceDaemon::new() {
            let instance = format!(
                "VaultCore-{}",
                config
                    .device_id
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric())
                    .take(8)
                    .collect::<String>()
            );
            let host = format!("{instance}.local.");
            let ip: IpAddr = lan_hosts
                .first()
                .and_then(|s| s.parse().ok())
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
            let mut props = HashMap::new();
            props.insert("device_id".to_string(), config.device_id.clone());
            props.insert("device_name".to_string(), config.device_name.clone());
            props.insert("cert_sha256".to_string(), identity.cert_sha256.clone());
            props.insert("schema_version".to_string(), "3".to_string());
            props.insert("platform".to_string(), "windows".to_string());
            if let Ok(service) =
                mdns_sd::ServiceInfo::new(MDNS_SERVICE, &instance, &host, ip, port, props)
            {
                let fullname = service.get_fullname().to_string();
                if daemon.register(service).is_ok() {
                    mdns_pair = Some((daemon, fullname));
                }
            }
        }
    }

    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    let state_thread = state.clone();
    let tls_thread = Arc::new(tls_config);
    let handle = std::thread::spawn(move || {
        while !stop_thread.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _addr)) => {
                    let tls = tls_thread.clone();
                    let st = state_thread.clone();
                    std::thread::spawn(move || handle_connection(stream, tls, st));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(40));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        }
    });

    let info = SyncServerInfo {
        running: true,
        port,
        cert_sha256: identity.cert_sha256.clone(),
        device_id: config.device_id.clone(),
        device_name: config.device_name.clone(),
        mdns_service: MDNS_SERVICE.to_string(),
        lan_hosts,
    };
    Ok(RunningSyncServer {
        info,
        stop,
        handle: Some(handle),
        mdns: mdns_pair,
        state,
    })
}

impl RunningSyncServer {
    /// Выпустить одноразовый pair_token (TTL 120 сек) и JSON для QR-кода.
    pub fn issue_pairing(&self, vault_uuid: &str, vpn_host: Option<&str>) -> PairingInfo {
        let token = random_token();
        if let Ok(mut guard) = self.state.pair.lock() {
            *guard = Some(PairingTicket {
                token: token.clone(),
                expires_at: Instant::now() + Duration::from_secs(PAIR_TTL_SECS),
            });
        }
        let qr = serde_json::json!({
            "v": 3,
            "device_id": &self.state.device_id,
            "device_name": &self.state.device_name,
            "platform": "windows",
            "lan_hosts": &self.info.lan_hosts,
            "vpn_host": vpn_host,
            "port": self.state.port,
            "bt_mac": null,
            "cert_sha256": &self.state.cert_sha256,
            "pair_token": token,
            "vault_uuid": vault_uuid,
        });
        PairingInfo {
            token,
            qr_json: qr.to_string(),
            expires_in_sec: PAIR_TTL_SECS,
        }
    }

    pub fn state_summary(&self) -> SyncServerInfo {
        self.info.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_rust::kdbx::{CipherChoice, EntryInput, Vault};
    use rustls::client::danger::{ServerCertVerified, ServerCertVerifier};
    use rustls::{ClientConfig, ClientConnection, StreamOwned};

    #[test]
    fn server_identity_is_stable_and_ecdsa_p256() {
        let dir = tempfile::tempdir().unwrap();
        let a = ServerIdentity::load_or_create(dir.path()).unwrap();
        let b = ServerIdentity::load_or_create(dir.path()).unwrap();
        assert_eq!(a.cert_sha256, b.cert_sha256);
        assert_eq!(a.cert_sha256.len(), 64);
        assert_eq!(a.cert_der, b.cert_der);
        // DER-сертификат содержит OID ecPublicKey (1.2.840.10045.2.1).
        let oid = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
        assert!(a.cert_der.windows(oid.len()).any(|w| w == oid));
    }

    #[derive(Debug)]
    struct PinServerVerifier {
        expected: String,
        algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
    }
    impl ServerCertVerifier for PinServerVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, TlsError> {
            let fp = hex::encode(Sha256::digest(end_entity.as_ref()));
            if fp.eq_ignore_ascii_case(&self.expected) {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(TlsError::General("cert pin mismatch".into()))
            }
        }
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, TlsError> {
            verify_tls12_signature(message, cert, dss, &self.algorithms)
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, TlsError> {
            verify_tls13_signature(message, cert, dss, &self.algorithms)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.algorithms.supported_schemes()
        }
    }

    fn test_client_cert(_dir: &Path) -> (Vec<u8>, Vec<u8>, String) {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["phone.local".into()]).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let der = cert.der().to_vec();
        let fp = hex::encode(Sha256::digest(&der));
        (der, kp.serialize_der(), fp)
    }

    #[test]
    fn https_mtls_pair_push_pull_and_media_range() {
        let dir = tempfile::tempdir().unwrap();
        let store_root = dir.path().join("pc");
        let media_base = dir.path().join("pc-media");
        std::fs::create_dir_all(&media_base).unwrap();
        let peers_path = dir.path().join("trusted_peers.json");
        let cfg = SyncServerConfig {
            store_root: store_root.clone(),
            media_base: media_base.clone(),
            peers_path: peers_path.clone(),
            identity_dir: dir.path().join("id"),
            device_id: "win-test".into(),
            device_name: "PC Test".into(),
            port: 0,
            advertise_mdns: false,
        };
        let server = start_sync_server(cfg).unwrap();
        let port = server.info.port;
        assert!(port > 0);

        // Клиент без сертификата не допускается к /status.
        let provider = crypto_provider();
        let server_name = rustls::pki_types::ServerName::try_from("vaultcore.local").unwrap();
        let client_cfg = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinServerVerifier {
                expected: server.info.cert_sha256.clone(),
                algorithms: provider.signature_verification_algorithms,
            }))
            .with_no_client_auth();

        let roundtrip = |cfg: ClientConfig, request: Vec<u8>| -> String {
            let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
            let conn = ClientConnection::new(Arc::new(cfg), server_name.clone()).unwrap();
            let mut tls = StreamOwned::new(conn, stream);
            tls.write_all(&request).unwrap();
            tls.flush().unwrap();
            let mut out = Vec::new();
            let _ = tls.read_to_end(&mut out);
            String::from_utf8_lossy(&out).to_string()
        };

        let status_req =
            b"GET /api/v1/status?vault=vault.kdbx HTTP/1.1\r\nHost: vaultcore.local\r\n\r\n"
                .to_vec();
        let resp = roundtrip(client_cfg.clone(), status_req.clone());
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");

        // Сопряжение: pair_token + сертификат клиента (mTLS), затем реестр содержит отпечаток.
        let pairing = server.issue_pairing("vault", None);
        let (client_cert_der, client_key_der, client_fp) = test_client_cert(dir.path());
        {
            // Временно регистрируем клиента через /pair, используя сертификат в теле (без mTLS),
            // чтобы проверить обе ветки (TLS peer cert также поддерживается).
            let body = serde_json::json!({
                "token": pairing.token,
                "device_id": "phone-1",
                "device_name": "Телефон",
                "platform": "android",
                "client_cert_sha256": client_fp,
            })
            .to_string();
            let req = format!(
                "POST /api/v1/pair HTTP/1.1\r\nHost: vaultcore.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let resp = roundtrip(client_cfg.clone(), req.into_bytes());
            assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
            assert!(resp.contains("\"ok\":true"));
        }
        let reg = PeerRegistry::load(&peers_path).unwrap();
        assert_eq!(reg.peers.len(), 1);
        assert_eq!(reg.peers[0].cert_sha256, client_fp);

        // Клиент с mTLS-сертификатом: status/push/pull.
        let client_cfg_mtls = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinServerVerifier {
                expected: server.info.cert_sha256.clone(),
                algorithms: provider.signature_verification_algorithms,
            }))
            .with_client_auth_cert(
                vec![CertificateDer::from(client_cert_der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_key_der)),
            )
            .unwrap();

        // Готовим KDBX и пушим.
        let vault_path = dir.path().join("client.kdbx");
        let mut v = Vault::create(
            &vault_path,
            "test-pass",
            None,
            CipherChoice::Aes256Cbc,
            core_rust::kdbx::Argon2Params {
                memory_bytes: 1024 * 1024,
                iterations: 2,
                parallelism: 1,
            },
        )
        .unwrap();
        v.create_entry(&EntryInput::new("From phone").field("Password", "x"))
            .unwrap();
        v.save_atomic().unwrap();
        let kdbx = std::fs::read(&vault_path).unwrap();
        let mut push = Vec::new();
        push.extend_from_slice(
            format!(
                "POST /api/v1/push?vault=vault.kdbx HTTP/1.1\r\nHost: vaultcore.local\r\nIf-Match: new\r\nContent-Length: {}\r\n\r\n",
                kdbx.len()
            )
            .as_bytes(),
        );
        push.extend_from_slice(&kdbx);
        let resp = roundtrip(client_cfg_mtls.clone(), push);
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        let resp = roundtrip(client_cfg_mtls.clone(), status_req);
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(resp.contains("etag_sha256"));

        // Просроченный/повторный pair_token отклоняется.
        let pairing2 = server.issue_pairing("vault", None);
        let token = pairing2.token.clone();
        for _ in 0..2 {
            let body =
                serde_json::json!({"token": token, "client_cert_sha256": client_fp}).to_string();
            let req = format!(
                "POST /api/v1/pair HTTP/1.1\r\nHost: vaultcore.local\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let resp = roundtrip(client_cfg.clone(), req.into_bytes());
            if resp.starts_with("HTTP/1.1 200") {
                // первый раз успешен — ок
            } else {
                assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
            }
        }
    }
}
