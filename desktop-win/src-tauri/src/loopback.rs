//! Защищённый локальный loopback HTTP 206 Range-сервер для потокового просмотра видео
//! из Медиа-сейфа без записи расшифрованных данных на диск.

use core_rust::media_vault::MediaVault;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;
use tiny_http::{Header, Response, Server, StatusCode};

pub struct LoopbackServer {
    pub port: u16,
    pub token: String,
    pub url: String,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Drop for LoopbackServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn header(name: &str, value: &str) -> Header {
    Header::from_bytes(name.as_bytes(), value.as_bytes()).expect("статический заголовок")
}

fn random_token() -> String {
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

fn parse_range(header_value: &str, total: u64) -> Option<(u64, u64)> {
    let spec = header_value.trim().strip_prefix("bytes=")?;
    let (start_s, end_s) = spec.split_once('-')?;
    if total == 0 {
        return None;
    }
    let (start, end) = if start_s.is_empty() {
        // bytes=-N (последние N байт)
        let n: u64 = end_s.parse().ok()?;
        if n == 0 {
            return None;
        }
        (total.saturating_sub(n), total - 1)
    } else {
        let start: u64 = start_s.parse().ok()?;
        let end = if end_s.is_empty() {
            total - 1
        } else {
            end_s.parse::<u64>().ok()?.min(total - 1)
        };
        (start, end)
    };
    if start > end || start >= total {
        return None;
    }
    Some((start, end))
}

/// Запустить loopback-сервер для одного медиа-блоба. Токен одноразовый для сессии просмотра.
pub fn start_loopback(vault: Arc<MediaVault>, media_id: String) -> Result<LoopbackServer, String> {
    let server = Server::http("127.0.0.1:0").map_err(|e| format!("loopback bind: {e}"))?;
    let port = server
        .server_addr()
        .to_ip()
        .map(|a| a.port())
        .ok_or_else(|| "не удалось определить порт loopback".to_string())?;
    let token = random_token();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    let token_thread = token.clone();
    let id_thread = media_id.clone();
    let meta = vault.meta(&media_id).map_err(|e| e.to_string())?;
    let total = meta.original_size;

    let handle = std::thread::spawn(move || {
        while !stop_thread.load(Ordering::SeqCst) {
            let Ok(Some(request)) = server.recv_timeout(Duration::from_millis(200)) else {
                continue;
            };
            let url = request.url().to_string();
            let (path, query) = url.split_once('?').unwrap_or((url.as_str(), ""));
            let supplied = query
                .split('&')
                .filter_map(|kv| kv.split_once('='))
                .find(|(k, _)| *k == "token")
                .map(|(_, v)| v.to_string())
                .unwrap_or_default();
            if supplied != token_thread || !path.starts_with("/stream") {
                let _ = request
                    .respond(Response::from_string("forbidden").with_status_code(StatusCode(403)));
                continue;
            }
            if request.method() != &tiny_http::Method::Get {
                let _ = request.respond(
                    Response::from_string("method not allowed").with_status_code(StatusCode(405)),
                );
                continue;
            }
            let range_header = request
                .headers()
                .iter()
                .find(|h| h.field.equiv("Range"))
                .map(|h| h.value.as_str().to_string());
            let (status, start, end) =
                match range_header.as_deref().and_then(|r| parse_range(r, total)) {
                    Some((s, e)) => (206u16, s, e),
                    None => {
                        if total == 0 {
                            (200, 0, 0)
                        } else {
                            (200, 0, total - 1)
                        }
                    }
                };
            let len = if total == 0 {
                0
            } else {
                (end - start + 1) as usize
            };
            let data = match vault.read_range(&id_thread, start, len) {
                Ok(d) => d,
                Err(e) => {
                    let _ = request.respond(
                        Response::from_string(format!("decrypt error: {e}"))
                            .with_status_code(StatusCode(500)),
                    );
                    continue;
                }
            };
            // Копия для отдачи по сокету; Zeroizing-оригинал затрётся при выходе из итерации.
            let body = data.to_vec();
            let mut resp = Response::from_data(body).with_status_code(StatusCode(status));
            resp.add_header(header("Content-Type", "video/mp4"));
            resp.add_header(header("Accept-Ranges", "bytes"));
            resp.add_header(header("Cache-Control", "no-store"));
            resp.add_header(header("Access-Control-Allow-Origin", "*"));
            if total > 0 {
                resp.add_header(header(
                    "Content-Range",
                    &format!("bytes {start}-{end}/{total}"),
                ));
            }
            let _ = request.respond(resp);
        }
    });

    Ok(LoopbackServer {
        port,
        url: format!("http://127.0.0.1:{port}/stream"),
        token,
        stop,
        handle: Some(handle),
    })
}

#[cfg(test)]
mod tests {
    use super::parse_range;

    #[test]
    fn parses_range_headers() {
        assert_eq!(parse_range("bytes=0-99", 1000), Some((0, 99)));
        assert_eq!(parse_range("bytes=500-", 1000), Some((500, 999)));
        assert_eq!(parse_range("bytes=-100", 1000), Some((900, 999)));
        assert_eq!(parse_range("bytes=900-2000", 1000), Some((900, 999)));
        assert_eq!(parse_range("bytes=2000-3000", 1000), None);
        assert_eq!(parse_range("items=0-1", 1000), None);
        assert_eq!(parse_range("bytes=0-0", 0), None);
    }
}
