//! Сессия синхронизации поверх Bluetooth RFCOMM/SPP (`SYNC_PROTOCOL.md` §5).
//!
//! Поверх потока выполняется рукопожатие `VCHE` (X25519 + pinning `cert_sha256`),
//! затем все VCBT-кадры шифруются прикладным E2E-слоем (`BtSecureChannel`) и
//! упаковываются в поток как `[длина u32 BE][зашифрованный конверт VCE1]`.
//!
//! Семантика операций совпадает с Wi-Fi REST-контуром:
//! `Status`, `PullReq` → `PullChunk*` + `Ack(etag)`,
//! `PushInit` → `PushChunk*` → `PushCommit` (конфликт возвращается как `Err{conflict}`),
//! `MediaManifest` и `MediaBlobRange` (докачка по диапазонам).

use crate::error::{CoreError, CoreResult};
use crate::sync_bt_frame::{
    BtFrame, BtIdentity, BtSecureChannel, HandshakeHello, InitiatorHandshake, Opcode,
    ResponderHandshake, MAX_PAYLOAD,
};
use crate::sync_http::{MediaBlobInfo, PushResult, SyncStatus, VaultSyncStore};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

/// Максимальный размер зашифрованного конверта (заголовок E2E + кадр + тег).
const MAX_ENVELOPE: usize = 4 + 8 + MAX_PAYLOAD + 64;
/// Полезная нагрузка чанка данных с учётом 4-байтного смещения/индекса.
const CHUNK_DATA: usize = MAX_PAYLOAD - 4;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct PushInit {
    vault: String,
    etag: String,
    size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ErrorPayload {
    error: String,
    #[serde(default)]
    conflict: bool,
    #[serde(default)]
    etag: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct MediaRangeRequest {
    id: String,
    start: u64,
    len: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct MediaRangeAck {
    start: u64,
    end: u64,
    total: u64,
}

fn err_payload(message: impl Into<String>) -> Vec<u8> {
    serde_json::to_vec(&ErrorPayload {
        error: message.into(),
        conflict: false,
        etag: None,
    })
    .unwrap_or_default()
}

fn conflict_payload(etag: &str) -> Vec<u8> {
    serde_json::to_vec(&ErrorPayload {
        error: "conflict".into(),
        conflict: true,
        etag: Some(etag.to_string()),
    })
    .unwrap_or_default()
}

fn parse_err(payload: &[u8]) -> ErrorPayload {
    serde_json::from_slice(payload).unwrap_or_else(|_| ErrorPayload {
        error: String::from_utf8_lossy(payload).to_string(),
        conflict: false,
        etag: None,
    })
}

/// Прочитать ровно `buf.len()` байт; `Ok(false)` — чистый EOF в начале чтения.
fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> CoreResult<bool> {
    let mut off = 0usize;
    while off < buf.len() {
        match reader.read(&mut buf[off..]) {
            Ok(0) => {
                if off == 0 {
                    return Ok(false);
                }
                return Err(CoreError::InvalidFormat(
                    "неожиданный обрыв BT-потока".into(),
                ));
            }
            Ok(n) => off += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(CoreError::Io(e)),
        }
    }
    Ok(true)
}

/// Записать зашифрованный кадр с 4-байтным префиксом длины.
pub fn write_sealed<W: Write>(
    writer: &mut W,
    channel: &mut BtSecureChannel,
    frame: &BtFrame,
) -> CoreResult<()> {
    let sealed = channel.seal_frame(frame)?;
    writer.write_all(&(sealed.len() as u32).to_be_bytes())?;
    writer.write_all(&sealed)?;
    writer.flush()?;
    Ok(())
}

/// Прочитать очередной зашифрованный кадр; `Ok(None)` — конец потока.
pub fn read_sealed<R: Read>(
    reader: &mut R,
    channel: &mut BtSecureChannel,
) -> CoreResult<Option<BtFrame>> {
    let mut len_buf = [0u8; 4];
    if !read_exact_or_eof(reader, &mut len_buf)? {
        return Ok(None);
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if !(28..=MAX_ENVELOPE + 16).contains(&len) {
        return Err(CoreError::InvalidFormat(format!(
            "некорректная длина E2E-конверта {len}"
        )));
    }
    let mut envelope = vec![0u8; len];
    read_exact_or_eof(reader, &mut envelope)?;
    let frame = channel.open_frame(&envelope)?;
    Ok(Some(frame))
}

/// Выполнить серверную часть рукопожатия (ответчик = ПК): прочитать 56-байтный `VCHE`,
/// проверить pinning и отправить ответ.
pub fn server_handshake<S: Read + Write>(
    stream: &mut S,
    identity: BtIdentity,
    expected_client_fp: &str,
) -> CoreResult<BtSecureChannel> {
    let mut hello = [0u8; 56];
    if !read_exact_or_eof(stream, &mut hello)? {
        return Err(CoreError::InvalidFormat(
            "клиент закрыл поток до рукопожатия".into(),
        ));
    }
    let responder = ResponderHandshake::accept(identity, expected_client_fp, &hello)?;
    stream.write_all(responder.reply_bytes())?;
    stream.flush()?;
    Ok(responder.into_channel())
}

/// Выполнить клиентскую часть рукопожатия (инициатор = телефон/клиент).
pub fn client_handshake<S: Read + Write>(
    stream: &mut S,
    identity: BtIdentity,
    expected_peer_fp: &str,
) -> CoreResult<BtSecureChannel> {
    let (initiator, hello) = InitiatorHandshake::start(identity, expected_peer_fp)?;
    stream.write_all(&hello)?;
    stream.flush()?;
    let mut reply = [0u8; 56];
    if !read_exact_or_eof(stream, &mut reply)? {
        return Err(CoreError::InvalidFormat(
            "сервер закрыл поток до ответа рукопожатия".into(),
        ));
    }
    initiator.finish(&reply)
}

/// Серверная сессия: обрабатывает кадры клиента до закрытия потока.
pub fn serve_bt_session<S: Read + Write>(
    stream: &mut S,
    channel: &mut BtSecureChannel,
    store: &VaultSyncStore,
    media_base: &std::path::Path,
) -> CoreResult<()> {
    loop {
        let Some(frame) = read_sealed(stream, channel)? else {
            return Ok(());
        };
        let seq = frame.seq_no;
        match frame.opcode {
            Opcode::Status => {
                let vault = String::from_utf8_lossy(&frame.payload).to_string();
                match store.status(&vault) {
                    Ok(status) => {
                        let payload = serde_json::to_vec(&status)?;
                        write_sealed(stream, channel, &BtFrame::new(Opcode::Ack, seq, payload))?;
                    }
                    Err(e) => write_sealed(
                        stream,
                        channel,
                        &BtFrame::new(Opcode::Err, seq, err_payload(e.to_string())),
                    )?,
                }
            }
            Opcode::PullReq => {
                let vault = String::from_utf8_lossy(&frame.payload).to_string();
                match store.pull(&vault, None) {
                    Ok(crate::sync_http::PullResult::Ok { etag, data }) => {
                        send_chunks(stream, channel, seq, &data)?;
                        write_sealed(
                            stream,
                            channel,
                            &BtFrame::new(Opcode::Ack, seq, etag.into_bytes()),
                        )?;
                    }
                    Ok(crate::sync_http::PullResult::NotModified { etag }) => {
                        write_sealed(
                            stream,
                            channel,
                            &BtFrame::new(Opcode::Ack, seq, etag.into_bytes()),
                        )?;
                    }
                    Err(e) => write_sealed(
                        stream,
                        channel,
                        &BtFrame::new(Opcode::Err, seq, err_payload(e.to_string())),
                    )?,
                }
            }
            Opcode::PushInit => {
                match handle_push_init(&frame.payload) {
                    Ok(init) => {
                        // Подтверждаем готовность; далее ждём PushChunk+PushCommit.
                        write_sealed(
                            stream,
                            channel,
                            &BtFrame::new(Opcode::Ack, seq, init.vault.as_bytes().to_vec()),
                        )?;
                        if let Err(e) = receive_push(stream, channel, store, &init) {
                            // Ошибки приёма чанков сообщаем на канале, если он ещё жив.
                            let _ = write_sealed(
                                stream,
                                channel,
                                &BtFrame::new(Opcode::Err, seq, err_payload(e.to_string())),
                            );
                        }
                    }
                    Err(e) => write_sealed(
                        stream,
                        channel,
                        &BtFrame::new(Opcode::Err, seq, err_payload(e.to_string())),
                    )?,
                }
            }
            Opcode::MediaManifest => match store.media_manifest(media_base) {
                Ok(list) => {
                    let payload = serde_json::to_vec(&list)?;
                    write_sealed(stream, channel, &BtFrame::new(Opcode::Ack, seq, payload))?;
                }
                Err(e) => write_sealed(
                    stream,
                    channel,
                    &BtFrame::new(Opcode::Err, seq, err_payload(e.to_string())),
                )?,
            },
            Opcode::MediaBlobRange => match handle_media_range(store, media_base, &frame.payload) {
                Ok((data, ack)) => {
                    send_chunks(stream, channel, seq, &data)?;
                    let payload = serde_json::to_vec(&ack)?;
                    write_sealed(stream, channel, &BtFrame::new(Opcode::Ack, seq, payload))?;
                }
                Err(e) => write_sealed(
                    stream,
                    channel,
                    &BtFrame::new(Opcode::Err, seq, err_payload(e.to_string())),
                )?,
            },
            other => write_sealed(
                stream,
                channel,
                &BtFrame::new(
                    Opcode::Err,
                    seq,
                    err_payload(format!("неожиданный opcode {other:?}")),
                ),
            )?,
        }
    }
}

fn send_chunks<W: Write>(
    writer: &mut W,
    channel: &mut BtSecureChannel,
    seq: u32,
    data: &[u8],
) -> CoreResult<()> {
    if data.is_empty() {
        return Ok(());
    }
    let mut idx = 0u32;
    let mut offset = 0usize;
    while offset < data.len() {
        let end = (offset + CHUNK_DATA).min(data.len());
        let mut payload = Vec::with_capacity(4 + end - offset);
        payload.extend_from_slice(&idx.to_be_bytes());
        payload.extend_from_slice(&data[offset..end]);
        write_sealed(
            writer,
            channel,
            &BtFrame::new(Opcode::PullChunk, seq, payload),
        )?;
        idx += 1;
        offset = end;
    }
    Ok(())
}

fn handle_push_init(payload: &[u8]) -> CoreResult<PushInit> {
    let init: PushInit = serde_json::from_slice(payload)?;
    if init.size > 64 * 1024 * 1024 {
        return Err(CoreError::InvalidFormat(
            "KDBX по Bluetooth больше 64 МиБ — используйте Wi-Fi".into(),
        ));
    }
    Ok(init)
}

fn receive_push<R: Read + Write>(
    stream: &mut R,
    channel: &mut BtSecureChannel,
    store: &VaultSyncStore,
    init: &PushInit,
) -> CoreResult<()> {
    let mut data = Vec::with_capacity(init.size as usize);
    let mut expected_offset = 0u32;
    loop {
        let Some(frame) = read_sealed(stream, channel)? else {
            return Err(CoreError::InvalidFormat(
                "поток закрыт во время приёма push".into(),
            ));
        };
        match frame.opcode {
            Opcode::PushChunk => {
                if frame.payload.len() < 4 {
                    return Err(CoreError::InvalidFormat("короткий PushChunk".into()));
                }
                let off = u32::from_be_bytes([
                    frame.payload[0],
                    frame.payload[1],
                    frame.payload[2],
                    frame.payload[3],
                ]);
                if off != expected_offset {
                    return Err(CoreError::InvalidFormat(format!(
                        "PushChunk offset {off} != ожидаемого {expected_offset}"
                    )));
                }
                data.extend_from_slice(&frame.payload[4..]);
                expected_offset = data.len() as u32;
            }
            Opcode::PushCommit => {
                if data.len() as u64 != init.size {
                    return Err(CoreError::InvalidFormat(format!(
                        "размер push {} не совпадает с заявленным {}",
                        data.len(),
                        init.size
                    )));
                }
                match store.push(&init.vault, &init.etag, &data)? {
                    PushResult::Ok { new_etag } => {
                        write_sealed(
                            stream,
                            channel,
                            &BtFrame::new(Opcode::Ack, frame.seq_no, new_etag.into_bytes()),
                        )?;
                    }
                    PushResult::Conflict { current_etag, .. } => {
                        write_sealed(
                            stream,
                            channel,
                            &BtFrame::new(
                                Opcode::Err,
                                frame.seq_no,
                                conflict_payload(&current_etag),
                            ),
                        )?;
                    }
                }
                return Ok(());
            }
            Opcode::Err => return Err(CoreError::InvalidFormat(parse_err(&frame.payload).error)),
            other => {
                return Err(CoreError::InvalidFormat(format!(
                    "неожиданный кадр {other:?} во время push"
                )))
            }
        }
    }
}

fn handle_media_range(
    store: &VaultSyncStore,
    media_base: &std::path::Path,
    payload: &[u8],
) -> CoreResult<(Vec<u8>, MediaRangeAck)> {
    let req: MediaRangeRequest = serde_json::from_slice(payload)?;
    let len = req.len.min(8 * 1024 * 1024) as usize;
    if len == 0 {
        return Err(CoreError::InvalidFormat("len не может быть 0".into()));
    }
    let end = req.start.saturating_add(len as u64 - 1);
    let (data, start, end_actual, total) =
        store.media_get_range(media_base, &req.id, Some(req.start), Some(end))?;
    Ok((
        data,
        MediaRangeAck {
            start,
            end: end_actual,
            total,
        },
    ))
}

/// Клиент Bluetooth-сессии (инициатор).
pub struct BtSyncClient<S: Read + Write> {
    stream: S,
    channel: BtSecureChannel,
    seq: u32,
}

/// Результат push: успех или конфликт etag (нужен pull + merge + повтор).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BtPushOutcome {
    Ok { new_etag: String },
    Conflict { current_etag: String },
}

impl<S: Read + Write> BtSyncClient<S> {
    pub fn connect(
        mut stream: S,
        identity: BtIdentity,
        expected_peer_fp: &str,
    ) -> CoreResult<Self> {
        let channel = client_handshake(&mut stream, identity, expected_peer_fp)?;
        Ok(Self {
            stream,
            channel,
            seq: 1,
        })
    }

    pub fn status(&mut self, vault: &str) -> CoreResult<SyncStatus> {
        let seq = self.next_seq();
        write_sealed(
            &mut self.stream,
            &mut self.channel,
            &BtFrame::new(Opcode::Status, seq, vault.as_bytes().to_vec()),
        )?;
        let frame = self.read_reply(seq)?;
        match frame.opcode {
            Opcode::Ack => Ok(serde_json::from_slice(&frame.payload)?),
            _ => Err(CoreError::InvalidFormat(parse_err(&frame.payload).error)),
        }
    }

    pub fn pull(&mut self, vault: &str) -> CoreResult<(String, Vec<u8>)> {
        let seq = self.next_seq();
        write_sealed(
            &mut self.stream,
            &mut self.channel,
            &BtFrame::new(Opcode::PullReq, seq, vault.as_bytes().to_vec()),
        )?;
        let mut data = Vec::new();
        let mut idx = 0u32;
        loop {
            let frame = self.read_reply(seq)?;
            match frame.opcode {
                Opcode::PullChunk => {
                    if frame.payload.len() < 4 {
                        return Err(CoreError::InvalidFormat("короткий PullChunk".into()));
                    }
                    let chunk_idx = u32::from_be_bytes([
                        frame.payload[0],
                        frame.payload[1],
                        frame.payload[2],
                        frame.payload[3],
                    ]);
                    if chunk_idx != idx {
                        return Err(CoreError::InvalidFormat("нарушен порядок PullChunk".into()));
                    }
                    data.extend_from_slice(&frame.payload[4..]);
                    idx += 1;
                }
                Opcode::Ack => {
                    let etag = String::from_utf8_lossy(&frame.payload).to_string();
                    return Ok((etag, data));
                }
                _ => return Err(CoreError::InvalidFormat(parse_err(&frame.payload).error)),
            }
        }
    }

    pub fn push(
        &mut self,
        vault: &str,
        expected_etag: &str,
        data: &[u8],
    ) -> CoreResult<BtPushOutcome> {
        let seq = self.next_seq();
        let init = PushInit {
            vault: vault.to_string(),
            etag: expected_etag.to_string(),
            size: data.len() as u64,
        };
        write_sealed(
            &mut self.stream,
            &mut self.channel,
            &BtFrame::new(Opcode::PushInit, seq, serde_json::to_vec(&init)?),
        )?;
        let ready = self.read_reply(seq)?;
        if ready.opcode != Opcode::Ack {
            let e = parse_err(&ready.payload);
            if e.conflict {
                return Ok(BtPushOutcome::Conflict {
                    current_etag: e.etag.unwrap_or_default(),
                });
            }
            return Err(CoreError::InvalidFormat(e.error));
        }
        let mut offset = 0usize;
        let mut off_u32 = 0u32;
        while offset < data.len() {
            let end = (offset + CHUNK_DATA).min(data.len());
            let mut payload = Vec::with_capacity(4 + end - offset);
            payload.extend_from_slice(&off_u32.to_be_bytes());
            payload.extend_from_slice(&data[offset..end]);
            write_sealed(
                &mut self.stream,
                &mut self.channel,
                &BtFrame::new(Opcode::PushChunk, seq, payload),
            )?;
            offset = end;
            off_u32 = offset as u32;
        }
        write_sealed(
            &mut self.stream,
            &mut self.channel,
            &BtFrame::new(Opcode::PushCommit, seq, Vec::new()),
        )?;
        let commit = self.read_reply(seq)?;
        match commit.opcode {
            Opcode::Ack => Ok(BtPushOutcome::Ok {
                new_etag: String::from_utf8_lossy(&commit.payload).to_string(),
            }),
            _ => {
                let e = parse_err(&commit.payload);
                if e.conflict {
                    Ok(BtPushOutcome::Conflict {
                        current_etag: e.etag.unwrap_or_default(),
                    })
                } else {
                    Err(CoreError::InvalidFormat(e.error))
                }
            }
        }
    }

    pub fn media_manifest(&mut self) -> CoreResult<Vec<MediaBlobInfo>> {
        let seq = self.next_seq();
        write_sealed(
            &mut self.stream,
            &mut self.channel,
            &BtFrame::new(Opcode::MediaManifest, seq, Vec::new()),
        )?;
        let frame = self.read_reply(seq)?;
        match frame.opcode {
            Opcode::Ack => Ok(serde_json::from_slice(&frame.payload)?),
            _ => Err(CoreError::InvalidFormat(parse_err(&frame.payload).error)),
        }
    }

    /// Скачать диапазон медиа-блоба (докачка); возвращает `(данные, start, end, total)`.
    pub fn media_get_range(
        &mut self,
        id: &str,
        start: u64,
        len: u64,
    ) -> CoreResult<(Vec<u8>, u64, u64, u64)> {
        let seq = self.next_seq();
        let req = MediaRangeRequest {
            id: id.to_string(),
            start,
            len,
        };
        write_sealed(
            &mut self.stream,
            &mut self.channel,
            &BtFrame::new(Opcode::MediaBlobRange, seq, serde_json::to_vec(&req)?),
        )?;
        let mut data = Vec::new();
        let mut idx = 0u32;
        loop {
            let frame = self.read_reply(seq)?;
            match frame.opcode {
                Opcode::PullChunk => {
                    if frame.payload.len() < 4 {
                        return Err(CoreError::InvalidFormat("короткий PullChunk".into()));
                    }
                    let chunk_idx = u32::from_be_bytes([
                        frame.payload[0],
                        frame.payload[1],
                        frame.payload[2],
                        frame.payload[3],
                    ]);
                    if chunk_idx != idx {
                        return Err(CoreError::InvalidFormat("нарушен порядок PullChunk".into()));
                    }
                    data.extend_from_slice(&frame.payload[4..]);
                    idx += 1;
                }
                Opcode::Ack => {
                    let ack: MediaRangeAck = serde_json::from_slice(&frame.payload)?;
                    return Ok((data, ack.start, ack.end, ack.total));
                }
                _ => return Err(CoreError::InvalidFormat(parse_err(&frame.payload).error)),
            }
        }
    }

    fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1);
        s
    }

    fn read_reply(&mut self, seq: u32) -> CoreResult<BtFrame> {
        let frame = read_sealed(&mut self.stream, &mut self.channel)?
            .ok_or_else(|| CoreError::InvalidFormat("BT-поток закрыт сервером".into()))?;
        if frame.seq_no != seq {
            return Err(CoreError::InvalidFormat(
                "seq_no ответа не совпадает с запросом".into(),
            ));
        }
        Ok(frame)
    }
}

/// Удобная обёртка для сервера: рукопожатие + обслуживание сессии до закрытия потока.
pub fn run_bt_server_stream<S: Read + Write>(
    mut stream: S,
    identity: BtIdentity,
    expected_client_fp: &str,
    store: &VaultSyncStore,
    media_base: &std::path::Path,
) -> CoreResult<()> {
    let mut channel = server_handshake(&mut stream, identity, expected_client_fp)?;
    serve_bt_session(&mut stream, &mut channel, store, media_base)
}

/// Хеш `cert_sha256` из 32-байтного публичного ключа (для QR/реестра).
pub fn fingerprint_of_public_key(public_key: &[u8; 32]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(public_key))
}

/// Сериализовать приветствие с явным nonce (для Kotlin-клиента через UniFFI).
pub fn make_hello_with_nonce(public_key: [u8; 32], nonce: [u8; 16]) -> Vec<u8> {
    HandshakeHello { public_key, nonce }.encode()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdbx::{merge_kdbx_bytes, EntryInput, Vault};
    use crate::media_vault::{MediaKind, MediaVault};
    use crate::sync_bt_frame::BtIdentity;
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    fn vault_bytes(dir: &std::path::Path, name: &str, entries: &[&str]) -> Vec<u8> {
        let path = dir.join(name);
        let mut v = Vault::create(
            &path,
            "bt-pass",
            None,
            crate::kdbx::CipherChoice::Aes256Cbc,
            crate::kdbx::Argon2Params {
                memory_bytes: 1024 * 1024,
                iterations: 2,
                parallelism: 1,
            },
        )
        .unwrap();
        for title in entries {
            v.create_entry(&EntryInput::new(title).field("Password", "pw"))
                .unwrap();
        }
        v.save_atomic().unwrap();
        std::fs::read(&path).unwrap()
    }

    #[test]
    fn bluetooth_e2e_session_conflict_merge_and_media_range() {
        let dir = tempfile::tempdir().unwrap();
        let server_root = dir.path().join("pc");
        std::fs::create_dir_all(&server_root).unwrap();
        let store = VaultSyncStore::new(&server_root);

        // Сервер: база + медиа-блоб.
        let seed = vault_bytes(dir.path(), "server_seed.kdbx", &["Server"]);
        let etag0 = match store.push("vault.kdbx", "new", &seed).unwrap() {
            PushResult::Ok { new_etag } => new_etag,
            _ => panic!(),
        };
        let media_vault = MediaVault::open_real(&server_root, [7u8; 32]).unwrap();
        let media_id = uuid::Uuid::new_v4().to_string();
        media_vault
            .encrypt_bytes(&media_id, MediaKind::Photo, &vec![42u8; 200_000])
            .unwrap();
        let blob_path = media_vault.root().join(format!("{media_id}.photo.vcm"));
        let blob = std::fs::read(&blob_path).unwrap();

        // Идентичности и pinning.
        let server_id = BtIdentity::from_secret_bytes([3u8; 32]);
        let client_id = BtIdentity::from_secret_bytes([5u8; 32]);
        let server_fp = server_id.cert_sha256();
        let client_fp = client_id.cert_sha256();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let store_clone = store.clone();
        let media_base = server_root.clone();
        let server_thread = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut channel = server_handshake(&mut stream, server_id, &client_fp).unwrap();
            serve_bt_session(&mut stream, &mut channel, &store_clone, &media_base).unwrap();
        });

        let stream = TcpStream::connect(addr).unwrap();
        let mut client = BtSyncClient::connect(stream, client_id, &server_fp).unwrap();

        // Status.
        let st = client.status("vault.kdbx").unwrap();
        assert_eq!(st.etag_sha256, etag0);
        assert_eq!(st.size_bytes, seed.len() as u64);

        // Pull.
        let (etag, pulled) = client.pull("vault.kdbx").unwrap();
        assert_eq!(etag, etag0);
        assert_eq!(pulled, seed);

        // Push с устаревшим etag → конфликт; pull + merge + retry.
        let local = vault_bytes(dir.path(), "client.kdbx", &["Client"]);
        let outcome = client.push("vault.kdbx", "deadbeef", &local).unwrap();
        assert!(matches!(outcome, BtPushOutcome::Conflict { .. }));
        let (cur_etag, remote) = client.pull("vault.kdbx").unwrap();
        let merged = merge_kdbx_bytes(&local, &remote, "bt-pass", None).unwrap();
        let outcome = client.push("vault.kdbx", &cur_etag, &merged).unwrap();
        let new_etag = match outcome {
            BtPushOutcome::Ok { new_etag } => new_etag,
            other => panic!("unexpected {other:?}"),
        };
        assert_ne!(new_etag, etag0);
        let (_e, final_bytes) = client.pull("vault.kdbx").unwrap();
        let final_path = dir.path().join("final.kdbx");
        std::fs::write(&final_path, &final_bytes).unwrap();
        let final_vault = Vault::open(&final_path, "bt-pass", None).unwrap();
        let titles: Vec<String> = final_vault
            .list_entries()
            .into_iter()
            .map(|e| e.title)
            .collect();
        assert!(titles.contains(&"Server".to_string()));
        assert!(titles.contains(&"Client".to_string()));

        // Media manifest и Range.
        let manifest = client.media_manifest().unwrap();
        let item = manifest.iter().find(|b| b.id == media_id).unwrap();
        assert_eq!(item.size_bytes, blob.len() as u64);
        let (part, start, end, total) = client.media_get_range(&media_id, 1000, 300_000).unwrap();
        assert_eq!(total, blob.len() as u64);
        assert_eq!((start, end), (1000, blob.len() as u64 - 1));
        assert_eq!(part, blob[1000..]);

        drop(client);
        server_thread.join().unwrap();
    }

    #[test]
    fn bluetooth_handshake_rejects_wrong_fingerprint() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server_id = BtIdentity::from_secret_bytes([9u8; 32]);
        let client_id = BtIdentity::from_secret_bytes([11u8; 32]);
        let client_fp = client_id.cert_sha256();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            server_handshake(&mut stream, server_id, &client_fp).map(|_| ())
        });
        let stream = TcpStream::connect(addr).unwrap();
        // Клиент ожидает неверный отпечаток сервера.
        let res = BtSyncClient::connect(stream, client_id, &"00".repeat(32));
        assert!(res.is_err());
        // Сервер получил hello с верным отпечатком клиента, но ответ не дошёл/клиент закрыл —
        // рукопожатие сервера либо успешно (ответ записан), либо ошибка записи; оба варианта допустимы.
        let _ = handle.join().unwrap();
    }
}
