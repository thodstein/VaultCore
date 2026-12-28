//! Транспорт 3C — P2P QUIC NAT-traversal через `iroh` (v1.2+).
//!
//! Каждый узел имеет Ed25519 `EndpointId` (публичный ключ iroh). QUIC-соединение
//! аутентифицируется ключами iroh и дополнительно проверяется по `transports.iroh_node_id`
//! из `trusted_peers.json`. Поверх двунаправленного QUIC-потока передаются кадры
//! `[len u32 BE][JSON-заголовки запроса]` + `[len u32 BE][тело]`, а ответ — аналогично;
//! обработка запросов идёт через общий `core_rust::sync_http::handle_http` (тот же контракт
//! `/status`, `/pull`, `/push`, `/api/v1/media/*`).

use core_rust::sync_http::{handle_http, HttpRequestLite, HttpResponseLite, VaultSyncStore};
use core_rust::sync_peers::PeerRegistry;
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, SecretKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

const P2P_ALPN: &[u8] = b"vaultcore/p2p/1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pRequestHead {
    pub method: String,
    pub target: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct P2pResponseHead {
    status: u16,
    headers: Vec<(String, String)>,
}

/// Идентификатор/статус iroh-узла для UI (приватный ключ наружу не отдаётся).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IrohNodeInfo {
    pub running: bool,
    pub node_id: String,
}

/// Постоянный Ed25519-ключ iroh (hex) — генерируется один раз и хранится в `%LOCALAPPDATA%`.
pub fn load_or_create_secret_hex(identity_dir: &std::path::Path) -> Result<String, String> {
    std::fs::create_dir_all(identity_dir).map_err(|e| e.to_string())?;
    let path = identity_dir.join("iroh-identity.hex");
    if let Ok(s) = std::fs::read_to_string(&path) {
        let s = s.trim().to_string();
        if s.len() == 64 && hex::decode(&s).map(|b| b.len() == 32).unwrap_or(false) {
            return Ok(s);
        }
    }
    let key = SecretKey::generate();
    let hex_key = hex::encode(key.to_bytes());
    std::fs::write(&path, &hex_key).map_err(|e| e.to_string())?;
    Ok(hex_key)
}

fn secret_from_hex(hex_key: &str) -> Result<SecretKey, String> {
    let bytes = hex::decode(hex_key.trim()).map_err(|e| format!("hex iroh-ключа: {e}"))?;
    if bytes.len() != 32 {
        return Err("iroh SecretKey должен быть 32 байта".into());
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(SecretKey::from_bytes(&arr))
}

/// Публичный EndpointId по hex приватного ключа.
pub fn node_id_from_secret(secret_hex: &str) -> Result<String, String> {
    let key = secret_from_hex(secret_hex)?;
    Ok(key.public().to_string())
}

/// Разобрать `iroh_node_id` (Ed25519 PublicKey в base32/hex-форме iroh) и опциональные
/// прямые адреса вида `node_id@ip:port,ip:port`.
pub fn parse_peer_addr(input: &str) -> Result<EndpointAddr, String> {
    let text = input.trim();
    let (id_part, addrs_part) = match text.split_once('@') {
        Some((id, rest)) => (id.trim(), Some(rest.trim())),
        None => (text, None),
    };
    let public: iroh::PublicKey = id_part
        .parse()
        .map_err(|e| format!("некорректный iroh node_id: {e}"))?;
    let mut addrs = Vec::new();
    if let Some(rest) = addrs_part {
        for raw in rest.split(',') {
            let raw = raw.trim();
            if raw.is_empty() {
                continue;
            }
            let sock: SocketAddr = raw.parse().map_err(|e| format!("адрес {raw}: {e}"))?;
            addrs.push(iroh::TransportAddr::Ip(sock));
        }
    }
    if addrs.is_empty() {
        Ok(EndpointAddr::new(public))
    } else {
        Ok(EndpointAddr::from_parts(public, addrs))
    }
}

// ===================== Кадрирование запросов поверх QUIC-потока =====================

fn encode_request(headers: &P2pRequestHead, body: &[u8]) -> Result<Vec<u8>, String> {
    let head = serde_json::to_vec(headers).map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(8 + head.len() + body.len());
    out.extend_from_slice(&(head.len() as u32).to_be_bytes());
    out.extend_from_slice(&head);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

fn decode_response(bytes: &[u8]) -> Result<HttpResponseLite, String> {
    if bytes.len() < 8 {
        return Err("короткий ответ P2P".into());
    }
    let hlen = u32::from_be_bytes(bytes[0..4].try_into().unwrap()) as usize;
    if bytes.len() < 8 + hlen {
        return Err("усечённый заголовок P2P-ответа".into());
    }
    let head: P2pResponseHead =
        serde_json::from_slice(&bytes[4..4 + hlen]).map_err(|e| format!("P2P-заголовок: {e}"))?;
    let bstart = 4 + hlen;
    let blen = u32::from_be_bytes(bytes[bstart..bstart + 4].try_into().unwrap()) as usize;
    if bytes.len() < bstart + 4 + blen {
        return Err("усечённое тело P2P-ответа".into());
    }
    Ok(HttpResponseLite {
        status: head.status,
        headers: head.headers,
        body: bytes[bstart + 4..bstart + 4 + blen].to_vec(),
    })
}

fn encode_response(resp: &HttpResponseLite) -> Result<Vec<u8>, String> {
    let head = P2pResponseHead {
        status: resp.status,
        headers: resp.headers.clone(),
    };
    let hbytes = serde_json::to_vec(&head).map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(8 + hbytes.len() + resp.body.len());
    out.extend_from_slice(&(hbytes.len() as u32).to_be_bytes());
    out.extend_from_slice(&hbytes);
    out.extend_from_slice(&(resp.body.len() as u32).to_be_bytes());
    out.extend_from_slice(&resp.body);
    Ok(out)
}

async fn read_frame_async<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Vec<u8>, String> {
    use tokio::io::AsyncReadExt;
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("чтение P2P-кадра: {e}"))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 96 * 1024 * 1024 {
        return Err("P2P-кадр превышает лимит".into());
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|e| format!("чтение тела P2P-кадра: {e}"))?;
    Ok(buf)
}

async fn read_request_async<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(P2pRequestHead, Vec<u8>), String> {
    let head_bytes = read_frame_async(reader).await?;
    let head: P2pRequestHead =
        serde_json::from_slice(&head_bytes).map_err(|e| format!("P2P head: {e}"))?;
    let body = read_frame_async(reader).await?;
    Ok((head, body))
}

async fn write_frame_async<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;
    writer
        .write_all(&(data.len() as u32).to_be_bytes())
        .await
        .map_err(|e| e.to_string())?;
    writer.write_all(data).await.map_err(|e| e.to_string())?;
    writer.flush().await.map_err(|e| e.to_string())
}

// ===================== Сервер iroh =====================

struct NodeState {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    info: IrohNodeInfo,
}

/// Запущенный iroh-узел (сервер P2P QUIC). Останавливается при Drop.
pub struct RunningIrohNode {
    state: Mutex<Option<NodeState>>,
}

impl RunningIrohNode {
    pub fn info(&self) -> IrohNodeInfo {
        self.state
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.info.clone()))
            .unwrap_or(IrohNodeInfo {
                running: false,
                node_id: String::new(),
            })
    }
}

impl Drop for RunningIrohNode {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.lock() {
            if let Some(mut st) = guard.take() {
                st.stop.store(true, Ordering::SeqCst);
                if let Some(h) = st.handle.take() {
                    let _ = h.join();
                }
            }
        }
    }
}

fn trusted_iroh_peers(peers_path: &std::path::Path) -> Vec<String> {
    PeerRegistry::load(peers_path)
        .map(|reg| {
            reg.peers
                .iter()
                .filter(|p| p.enabled)
                .filter_map(|p| p.transports.iroh_node_id.clone())
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// Запустить iroh-узел, принимающий P2P-запросы `/api/v1/*`.
pub fn start_iroh_node(
    secret_hex: String,
    store_root: PathBuf,
    media_base: PathBuf,
    peers_path: PathBuf,
) -> Result<RunningIrohNode, String> {
    let key = secret_from_hex(&secret_hex)?;
    let node_id = key.public().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime: {e}"))?;
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();
    let id_for_thread = node_id.clone();
    let handle = std::thread::spawn(move || {
        let ep = runtime.block_on(async {
            Endpoint::builder(presets::N0)
                .secret_key(key)
                .alpns(vec![P2P_ALPN.to_vec()])
                .bind()
                .await
        });
        let endpoint = match ep {
            Ok(e) => e,
            Err(e) => {
                let _ = ready_tx.send(Err(format!("iroh bind: {e}")));
                return;
            }
        };
        let _ = ready_tx.send(Ok(()));
        let _store = VaultSyncStore::new(&store_root);
        runtime.block_on(async {
            let store = VaultSyncStore::new(&store_root);
            let media = media_base.clone();
            let peers = peers_path.clone();
            while !stop_thread.load(Ordering::SeqCst) {
                let incoming =
                    tokio::time::timeout(Duration::from_millis(400), endpoint.accept()).await;
                let Ok(Some(incoming)) = incoming else {
                    continue;
                };
                let conn = match incoming.await {
                    Ok(c) => c,
                    Err(_) => continue,
                };
                let remote = conn.remote_id().to_string();
                let trusted = trusted_iroh_peers(&peers);
                if !trusted.is_empty() && !trusted.iter().any(|id| id == &remote) {
                    conn.close(1u8.into(), b"untrusted iroh node");
                    continue;
                }
                let store_c = store.clone();
                let media_c = media.clone();
                tokio::spawn(async move {
                    let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                        return;
                    };
                    let Ok((head, body)) = read_request_async(&mut recv).await else {
                        return;
                    };
                    let req = HttpRequestLite {
                        method: head.method,
                        target: head.target,
                        headers: head.headers,
                        body,
                    };
                    let resp = handle_http(&store_c, &media_c, &req);
                    if let Ok(encoded) = encode_response(&resp) {
                        let _ = write_frame_async(&mut send, &encoded).await;
                        let _ = send.finish();
                    }
                    let _ = conn.closed().await;
                });
            }
            endpoint.close().await;
        });
    });
    match ready_rx.recv_timeout(Duration::from_secs(15)) {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            let _ = handle.join();
            return Err(e);
        }
        Err(_) => return Err("таймаут запуска iroh-узла".into()),
    }
    let info = IrohNodeInfo {
        running: true,
        node_id,
    };
    let _ = id_for_thread;
    Ok(RunningIrohNode {
        state: Mutex::new(Some(NodeState {
            stop,
            handle: Some(handle),
            info,
        })),
    })
}

// ===================== Клиент iroh =====================

/// P2P-клиент iroh: один узел + методы синхронного запроса к `/api/v1/*` пира.
pub struct IrohClient {
    runtime: tokio::runtime::Runtime,
    endpoint: Endpoint,
    peer: EndpointAddr,
}

impl IrohClient {
    pub fn connect(secret_hex: &str, peer_node_id: &str) -> Result<Self, String> {
        let key = secret_from_hex(secret_hex)?;
        let peer = parse_peer_addr(peer_node_id)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("tokio runtime: {e}"))?;
        let endpoint = runtime
            .block_on(async { Endpoint::builder(presets::N0).secret_key(key).bind().await })
            .map_err(|e| format!("iroh bind: {e}"))?;
        Ok(Self {
            runtime,
            endpoint,
            peer,
        })
    }

    pub fn request(
        &self,
        method: &str,
        target: &str,
        headers: BTreeMap<String, String>,
        body: Vec<u8>,
    ) -> Result<HttpResponseLite, String> {
        let head = P2pRequestHead {
            method: method.to_string(),
            target: target.to_string(),
            headers,
        };
        let encoded = encode_request(&head, &body)?;
        let peer = self.peer.clone();
        self.runtime.block_on(async {
            let conn = self
                .endpoint
                .connect(peer, P2P_ALPN)
                .await
                .map_err(|e| format!("iroh connect: {e}"))?;
            let (mut send, mut recv) = conn
                .open_bi()
                .await
                .map_err(|e| format!("iroh open_bi: {e}"))?;
            // Кадр запроса: заголовок + тело, упакованные encode_request.
            let head_bytes = &encoded[..];
            send.write_all(head_bytes)
                .await
                .map_err(|e| format!("iroh write: {e}"))?;
            send.finish().map_err(|e| format!("iroh finish: {e}"))?;
            let mut resp_bytes = Vec::new();
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = recv
                    .read(&mut buf)
                    .await
                    .map_err(|e| format!("iroh read: {e}"))?;
                match n {
                    Some(0) | None => break,
                    Some(n) => resp_bytes.extend_from_slice(&buf[..n]),
                }
            }
            let resp = decode_response(&resp_bytes)?;
            conn.close(0u8.into(), b"ok");
            Ok(resp)
        })
    }
}

impl Drop for IrohClient {
    fn drop(&mut self) {
        let ep = self.endpoint.clone();
        self.runtime.block_on(async { ep.close().await });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_node_id_roundtrip_and_frame_codec() {
        let a = load_or_create_secret_hex(&std::env::temp_dir().join("vc-iroh-test-id")).unwrap();
        let b = load_or_create_secret_hex(&std::env::temp_dir().join("vc-iroh-test-id")).unwrap();
        assert_eq!(a, b);
        let id = node_id_from_secret(&a).unwrap();
        assert!(!id.is_empty());
        let addr = parse_peer_addr(&id).unwrap();
        assert_eq!(addr.id.to_string(), id);
        let parsed = parse_peer_addr(&format!("{id}@127.0.0.1:18443")).unwrap();
        assert_eq!(parsed.id.to_string(), id);
        assert!(parse_peer_addr("not-a-node-id").is_err());

        // Кодек ответа.
        let resp = HttpResponseLite::json(200, &serde_json::json!({"ok": true}));
        let encoded = encode_response(&resp).unwrap();
        let decoded = decode_response(&encoded).unwrap();
        assert_eq!(decoded.status, 200);
        assert_eq!(decoded.body, resp.body);
    }
}
