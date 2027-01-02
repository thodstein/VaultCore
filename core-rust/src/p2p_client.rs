//! P2P QUIC клиент VaultCore (транспорт 3C, `iroh`) для Android/UniFFI.
//!
//! Протокол поверх QUIC bi-stream (ALPN `vaultcore/p2p/1`), совместимый с `desktop-win`:
//! - запрос: `[u32 BE len][JSON {"method","target","headers"}][u32 BE len][body]`;
//! - ответ: `[u32 BE len][JSON {"status":u16,"headers":[[k,v],...]}][u32 BE len][body]`.
//!
//! Аутентификацию пира выполняет iroh (Ed25519 `EndpointId`), а привязка к доверенному
//! устройству обеспечивается тем, что `peer` берётся из `transports.iroh_node_id` в
//! `trusted_peers.json` (desktop-сервер дополнительно сверяет `remote_id()`).

use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey, TransportAddr};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// ALPN прикладного протокола VaultCore P2P.
pub const P2P_ALPN: &[u8] = b"vaultcore/p2p/1";

/// Максимальный размер одного кадра/ответа (96 МиБ).
const MAX_FRAME: usize = 96 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Заголовок P2P-запроса (JSON-объект в первом кадре).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pRequestHead {
    pub method: String,
    pub target: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

/// Заголовок P2P-ответа (JSON-объект в первом кадре ответа).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct P2pResponseHead {
    status: u16,
    headers: Vec<(String, String)>,
}

/// Ответ P2P-запроса (статус, заголовки, тело).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2pResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl P2pResponse {
    /// Значение заголовка без учёта регистра имени.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Сгенерировать Ed25519-секрет iroh (hex, 32 байта).
pub fn generate_secret_hex() -> String {
    let key = SecretKey::generate();
    hex::encode(key.to_bytes())
}

/// Разобрать hex-секрет iroh (64 hex-символа).
pub fn secret_from_hex(secret_hex: &str) -> Result<SecretKey, String> {
    let bytes = hex::decode(secret_hex.trim()).map_err(|e| format!("hex iroh-ключа: {e}"))?;
    if bytes.len() != 32 {
        return Err("iroh SecretKey должен быть 32 байта (64 hex-символа)".into());
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(SecretKey::from_bytes(&arr))
}

/// Публичный `node_id` iroh по hex-секрету.
pub fn node_id_from_secret(secret_hex: &str) -> Result<String, String> {
    let key = secret_from_hex(secret_hex)?;
    Ok(key.public().to_string())
}

/// Разобрать `node_id` или `node_id@ip:port,ip:port` (как в desktop-win).
pub fn parse_peer_addr(input: &str) -> Result<EndpointAddr, String> {
    let text = input.trim();
    if text.is_empty() {
        return Err("пустой iroh node_id".into());
    }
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
            addrs.push(TransportAddr::Ip(sock));
        }
    }
    if addrs.is_empty() {
        Ok(EndpointAddr::new(public))
    } else {
        Ok(EndpointAddr::from_parts(public, addrs))
    }
}

/// Если пир задан только loopback-адресами, используем локальный preset без discovery/relay:
/// это исключает обращения во внешнюю сеть (тесты и синхронизация с 127.0.0.1).
fn loopback_bind_addr(peer: &EndpointAddr) -> Option<SocketAddr> {
    if peer.addrs.is_empty() {
        return None;
    }
    let mut has_v4 = false;
    let mut has_v6 = false;
    for addr in &peer.addrs {
        match addr {
            TransportAddr::Ip(sock) if sock.ip().is_loopback() => {
                if sock.is_ipv4() {
                    has_v4 = true;
                } else {
                    has_v6 = true;
                }
            }
            _ => return None,
        }
    }
    if has_v4 {
        Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
    } else if has_v6 {
        Some(SocketAddr::from((Ipv6Addr::LOCALHOST, 0)))
    } else {
        None
    }
}

// ===================== Кадрирование =====================

fn encode_request(head: &P2pRequestHead, body: &[u8]) -> Result<Vec<u8>, String> {
    let head_bytes = serde_json::to_vec(head).map_err(|e| format!("P2P-заголовок запроса: {e}"))?;
    if head_bytes.len() > MAX_FRAME || body.len() > MAX_FRAME {
        return Err("P2P-запрос превышает лимит".into());
    }
    let mut out = Vec::with_capacity(8 + head_bytes.len() + body.len());
    out.extend_from_slice(&(head_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(&head_bytes);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

fn decode_response_inner(bytes: &[u8]) -> Result<P2pResponse, String> {
    if bytes.len() < 8 {
        return Err("короткий ответ P2P".into());
    }
    let hlen = u32::from_be_bytes(bytes[0..4].try_into().expect("4 bytes")) as usize;
    if hlen > MAX_FRAME {
        return Err("P2P-ответ: заголовок превышает лимит".into());
    }
    if bytes.len() < 8 + hlen {
        return Err("усечённый заголовок P2P-ответа".into());
    }
    let head: P2pResponseHead =
        serde_json::from_slice(&bytes[4..4 + hlen]).map_err(|e| format!("P2P-заголовок: {e}"))?;
    let bstart = 4 + hlen;
    let blen = u32::from_be_bytes(bytes[bstart..bstart + 4].try_into().expect("4 bytes")) as usize;
    if blen > MAX_FRAME {
        return Err("P2P-ответ: тело превышает лимит".into());
    }
    let total = bstart + 4 + blen;
    if bytes.len() < total {
        return Err("усечённое тело P2P-ответа".into());
    }
    if bytes.len() > total {
        return Err("лишние байты в P2P-ответе".into());
    }
    Ok(P2pResponse {
        status: head.status,
        headers: head.headers,
        body: bytes[bstart + 4..total].to_vec(),
    })
}

fn decode_response(bytes: &[u8]) -> Result<P2pResponse, String> {
    match decode_response_inner(bytes) {
        Ok(resp) => Ok(resp),
        Err(inner_err) => {
            // Совместимость с desktop-win: серверный `write_frame_async` добавляет внешний
            // кадр `[u32 BE len][payload]` вокруг документированного ответа.
            if bytes.len() > 4 {
                let outer = u32::from_be_bytes(bytes[0..4].try_into().expect("4 bytes")) as usize;
                if outer == bytes.len() - 4 {
                    if let Ok(resp) = decode_response_inner(&bytes[4..]) {
                        return Ok(resp);
                    }
                }
            }
            Err(inner_err)
        }
    }
}

// ===================== Клиент iroh =====================

/// Синхронный P2P-клиент: один iroh `Endpoint` и методы запроса к `/api/v1/*` пира.
pub struct IrohClient {
    runtime: tokio::runtime::Runtime,
    endpoint: Endpoint,
    peer: EndpointAddr,
    closed: AtomicBool,
}

impl IrohClient {
    /// Открыть клиент к пиру (`node_id` или `node_id@ip:port,...`).
    pub fn open(secret_hex: &str, peer: &str) -> Result<Self, String> {
        let key = secret_from_hex(secret_hex)?;
        let peer = parse_peer_addr(peer)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("tokio runtime: {e}"))?;
        let local_only = loopback_bind_addr(&peer);
        let endpoint = runtime.block_on(async {
            if let Some(bind) = local_only {
                // Локальный пир: без discovery/relay, только loopback-сокет.
                Endpoint::builder(presets::Minimal)
                    .secret_key(key)
                    .clear_ip_transports()
                    .relay_mode(RelayMode::Disabled)
                    .bind_addr(bind)
                    .map_err(|e| format!("iroh bind_addr: {e}"))?
                    .bind()
                    .await
                    .map_err(|e| format!("iroh bind: {e}"))
            } else {
                Endpoint::builder(presets::N0)
                    .secret_key(key)
                    .bind()
                    .await
                    .map_err(|e| format!("iroh bind: {e}"))
            }
        })?;
        Ok(Self {
            runtime,
            endpoint,
            peer,
            closed: AtomicBool::new(false),
        })
    }

    /// Выполнить запрос `method target` с заголовками (имена приводятся к нижнему регистру,
    /// как ожидает `sync_http::handle_http`) и телом; вернуть ответ пира.
    pub fn request(
        &self,
        method: &str,
        target: &str,
        headers: BTreeMap<String, String>,
        body: Vec<u8>,
    ) -> Result<P2pResponse, String> {
        if self.closed.load(Ordering::SeqCst) {
            return Err("P2P-клиент уже закрыт".into());
        }
        let normalized: BTreeMap<String, String> = headers
            .into_iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v))
            .collect();
        let head = P2pRequestHead {
            method: method.to_string(),
            target: target.to_string(),
            headers: normalized,
        };
        let encoded = encode_request(&head, &body)?;
        let peer = self.peer.clone();
        self.runtime.block_on(async {
            let conn =
                match tokio::time::timeout(CONNECT_TIMEOUT, self.endpoint.connect(peer, P2P_ALPN))
                    .await
                {
                    Ok(Ok(conn)) => conn,
                    Ok(Err(e)) => return Err(format!("iroh connect: {e}")),
                    Err(_) => return Err("таймаут подключения к P2P-пиру (30 с)".to_string()),
                };
            let exchange = async {
                let (mut send, mut recv) = conn
                    .open_bi()
                    .await
                    .map_err(|e| format!("iroh open_bi: {e}"))?;
                send.write_all(&encoded)
                    .await
                    .map_err(|e| format!("iroh write: {e}"))?;
                send.finish().map_err(|e| format!("iroh finish: {e}"))?;
                let mut resp_bytes = Vec::new();
                let mut buf = [0u8; 64 * 1024];
                loop {
                    match recv
                        .read(&mut buf)
                        .await
                        .map_err(|e| format!("iroh read: {e}"))?
                    {
                        Some(0) | None => break,
                        Some(n) => {
                            if resp_bytes.len() + n > MAX_FRAME + 4 {
                                return Err("P2P-ответ превышает лимит".into());
                            }
                            resp_bytes.extend_from_slice(&buf[..n]);
                        }
                    }
                }
                decode_response(&resp_bytes)
            };
            match tokio::time::timeout(REQUEST_TIMEOUT, exchange).await {
                Ok(resp) => {
                    conn.close(0u8.into(), b"ok");
                    resp
                }
                Err(_) => {
                    conn.close(1u8.into(), b"timeout");
                    Err("таймаут P2P-запроса (60 с)".to_string())
                }
            }
        })
    }

    /// Закрыть endpoint (идемпотентно). Ресурсы освобождаются и в `Drop`.
    pub fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let endpoint = self.endpoint.clone();
        self.runtime.block_on(async {
            let _ = tokio::time::timeout(CLOSE_TIMEOUT, endpoint.close()).await;
        });
    }
}

impl Drop for IrohClient {
    fn drop(&mut self) {
        self.close();
    }
}

// ===================== Глобальный реестр клиентов (для UniFFI) =====================

static CLIENTS: OnceLock<Mutex<HashMap<u64, Arc<IrohClient>>>> = OnceLock::new();
static NEXT_CLIENT_ID: AtomicU64 = AtomicU64::new(1);

fn registry() -> &'static Mutex<HashMap<u64, Arc<IrohClient>>> {
    CLIENTS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Открыть P2P-клиент и зарегистрировать его под уникальным handle.
pub fn client_open(secret_hex: &str, peer: &str) -> Result<u64, String> {
    let client = Arc::new(IrohClient::open(secret_hex, peer)?);
    let handle = NEXT_CLIENT_ID.fetch_add(1, Ordering::SeqCst);
    let mut map = registry()
        .lock()
        .map_err(|_| "блокировка реестра P2P-клиентов".to_string())?;
    map.insert(handle, client);
    Ok(handle)
}

/// Выполнить запрос через зарегистрированный клиент.
pub fn client_request(
    handle: u64,
    method: &str,
    target: &str,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
) -> Result<P2pResponse, String> {
    let client = {
        let map = registry()
            .lock()
            .map_err(|_| "блокировка реестра P2P-клиентов".to_string())?;
        map.get(&handle)
            .cloned()
            .ok_or_else(|| format!("P2P-клиент с handle {handle} не найден или закрыт"))?
    };
    client.request(method, target, headers, body)
}

/// Закрыть и удалить клиент из реестра (идемпотентно).
pub fn client_close(handle: u64) {
    let removed = registry()
        .lock()
        .ok()
        .and_then(|mut map| map.remove(&handle));
    if let Some(client) = removed {
        client.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    fn encode_response(resp: &P2pResponse) -> Result<Vec<u8>, String> {
        let head = P2pResponseHead {
            status: resp.status,
            headers: resp.headers.clone(),
        };
        let head_bytes =
            serde_json::to_vec(&head).map_err(|e| format!("P2P-заголовок ответа: {e}"))?;
        let mut out = Vec::with_capacity(8 + head_bytes.len() + resp.body.len());
        out.extend_from_slice(&(head_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&head_bytes);
        out.extend_from_slice(&(resp.body.len() as u32).to_be_bytes());
        out.extend_from_slice(&resp.body);
        Ok(out)
    }

    async fn read_frame<R: tokio::io::AsyncRead + Unpin>(
        reader: &mut R,
    ) -> Result<Vec<u8>, String> {
        let mut len_buf = [0u8; 4];
        reader
            .read_exact(&mut len_buf)
            .await
            .map_err(|e| format!("чтение P2P-кадра: {e}"))?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len > MAX_FRAME {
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
        let head_bytes = read_frame(reader).await?;
        let head: P2pRequestHead =
            serde_json::from_slice(&head_bytes).map_err(|e| format!("P2P head: {e}"))?;
        let body = read_frame(reader).await?;
        Ok((head, body))
    }

    #[test]
    fn secret_node_id_and_peer_addr_parsing() {
        let secret = generate_secret_hex();
        assert_eq!(secret.len(), 64);
        assert!(hex::decode(&secret).map(|b| b.len() == 32).unwrap_or(false));
        let id = node_id_from_secret(&secret).unwrap();
        assert!(!id.is_empty());
        assert_eq!(node_id_from_secret(&secret).unwrap(), id);

        let plain = parse_peer_addr(&id).unwrap();
        assert_eq!(plain.id.to_string(), id);
        assert!(plain.addrs.is_empty());

        let direct = parse_peer_addr(&format!("{id}@127.0.0.1:18443,127.0.0.1:18444")).unwrap();
        assert_eq!(direct.id.to_string(), id);
        assert_eq!(direct.addrs.len(), 2);

        let loopback = parse_peer_addr(&format!("{id}@127.0.0.1:9999")).unwrap();
        assert_eq!(
            loopback_bind_addr(&loopback),
            Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        );
        // node_id без адресов — не loopback: используется N0 preset.
        assert_eq!(loopback_bind_addr(&plain), None);
        let remote = parse_peer_addr(&format!("{id}@192.168.1.10:18443")).unwrap();
        assert_eq!(loopback_bind_addr(&remote), None);

        assert!(parse_peer_addr("").is_err());
        assert!(parse_peer_addr("not-a-node-id").is_err());
        assert!(parse_peer_addr(&format!("{id}@не-адрес")).is_err());
        assert!(node_id_from_secret("zz").is_err());
        assert!(node_id_from_secret(&"00".repeat(31)).is_err());
    }

    #[test]
    fn response_codec_documented_and_desktop_framing() {
        let resp = P2pResponse {
            status: 201,
            headers: vec![
                ("ETag".into(), "\"abc\"".into()),
                ("Content-Type".into(), "application/json".into()),
            ],
            body: br#"{"etag":"abc"}"#.to_vec(),
        };
        let encoded = encode_response(&resp).unwrap();
        let decoded = decode_response(&encoded).unwrap();
        assert_eq!(decoded, resp);
        assert_eq!(decoded.header("etag"), Some("\"abc\""));
        assert_eq!(decoded.header("CONTENT-TYPE"), Some("application/json"));

        // desktop-win сервер оборачивает payload в общий кадр [u32 len][payload].
        let mut framed = Vec::with_capacity(4 + encoded.len());
        framed.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
        framed.extend_from_slice(&encoded);
        assert_eq!(decode_response(&framed).unwrap(), resp);

        // Битый/усечённый ответ отвергается.
        assert!(decode_response(&encoded[..encoded.len() - 1]).is_err());
        assert!(decode_response(&encoded[..3]).is_err());
        assert!(decode_response(&[]).is_err());
        let mut with_trailing = encoded.clone();
        with_trailing.push(0);
        assert!(decode_response(&with_trailing).is_err());
    }

    #[test]
    fn loopback_client_request_roundtrip() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let server_secret = SecretKey::generate();
        let server_id = server_secret.public().to_string();
        let server_ep = runtime
            .block_on(async {
                Endpoint::builder(presets::Minimal)
                    .secret_key(server_secret)
                    .alpns(vec![P2P_ALPN.to_vec()])
                    .clear_ip_transports()
                    .relay_mode(RelayMode::Disabled)
                    .bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                    .map_err(|e| e.to_string())?
                    .bind()
                    .await
                    .map_err(|e| e.to_string())
            })
            .unwrap();
        let addr = server_ep.bound_sockets()[0];
        assert!(addr.ip().is_loopback(), "loopback bind: {addr}");

        let server_task = runtime.spawn(async move {
            let incoming = server_ep.accept().await.expect("incoming connection");
            let conn = incoming.await.expect("accept connection");
            let (mut send, mut recv) = conn.accept_bi().await.expect("accept bi-stream");
            let (head, body) = read_request_async(&mut recv).await.expect("read request");
            assert_eq!(head.method, "GET");
            assert_eq!(head.target, "/api/v1/status?vault=vault.kdbx");
            assert_eq!(
                head.headers.get("if-none-match").map(String::as_str),
                Some("\"etag-1\"")
            );
            assert!(!head.headers.contains_key("If-None-Match"));
            assert_eq!(body, b"payload");
            let resp = P2pResponse {
                status: 200,
                headers: vec![
                    ("ETag".into(), "\"etag-1\"".into()),
                    ("Content-Type".into(), "application/json".into()),
                ],
                body: br#"{"ok":true}"#.to_vec(),
            };
            let encoded = encode_response(&resp).unwrap();
            send.write_all(&encoded).await.unwrap();
            send.finish().unwrap();
            let _ = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
            server_ep.close().await;
        });

        let client_secret = generate_secret_hex();
        let handle = client_open(&client_secret, &format!("{server_id}@{addr}")).unwrap();
        let mut headers = BTreeMap::new();
        headers.insert("If-None-Match".to_string(), "\"etag-1\"".to_string());
        let resp = client_request(
            handle,
            "GET",
            "/api/v1/status?vault=vault.kdbx",
            headers,
            b"payload".to_vec(),
        )
        .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.header("etag"), Some("\"etag-1\""));
        assert_eq!(resp.header("content-type"), Some("application/json"));
        assert_eq!(resp.body, br#"{"ok":true}"#);

        client_close(handle);
        // Повторный close идемпотентен, закрытый handle даёт понятную ошибку.
        client_close(handle);
        let err = client_request(
            handle,
            "GET",
            "/api/v1/status?vault=vault.kdbx",
            BTreeMap::new(),
            Vec::new(),
        )
        .unwrap_err();
        assert!(err.contains("не найден"), "{err}");

        runtime.block_on(async {
            let _ = tokio::time::timeout(Duration::from_secs(10), server_task).await;
        });
    }
}
