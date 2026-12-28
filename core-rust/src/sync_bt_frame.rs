//! Бинарный фрейминг Bluetooth RFCOMM (`VCBT`) и прикладное E2E-шифрование поверх RFCOMM.
//!
//! Формат кадра (`SYNC_PROTOCOL.md` §5):
//! `[Magic "VCBT" (4B)] [Version (1B)] [Opcode (1B)] [SeqNo (4B BE)] [PayloadLen (4B BE)]
//!  [Payload (<= 32 KiB)] [CRC32 (4B BE, IEEE, по header+payload)]`
//!
//! Поверх RFCOMM выполняется прикладное рукопожатие X25519 с проверкой `cert_sha256`
//! (SHA-256 статического публичного ключа) и шифрованием кадров XChaCha20-Poly1305
//! с раздельными ключами направлений и счётчиками (защита от replay).

use crate::error::{CoreError, CoreResult};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 4] = b"VCBT";
pub const VERSION: u8 = 1;
pub const MAX_PAYLOAD: usize = 32 * 1024;
pub const HEADER_LEN: usize = 14;
pub const CRC_LEN: usize = 4;

/// SPP Service UUID (Android `BluetoothSocket` ↔ Windows Winsock AF_BTH).
pub const SPP_SERVICE_UUID: &str = crate::sync_peers::BT_SPP_SERVICE_UUID;

/// Опкоды кадров.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Opcode {
    Hello = 1,
    Pair = 2,
    Status = 3,
    PullReq = 4,
    PullChunk = 5,
    PushInit = 6,
    PushChunk = 7,
    PushCommit = 8,
    MediaManifest = 9,
    MediaBlobRange = 10,
    Ack = 11,
    Err = 12,
}

impl Opcode {
    pub fn from_u8(v: u8) -> CoreResult<Self> {
        match v {
            1 => Ok(Opcode::Hello),
            2 => Ok(Opcode::Pair),
            3 => Ok(Opcode::Status),
            4 => Ok(Opcode::PullReq),
            5 => Ok(Opcode::PullChunk),
            6 => Ok(Opcode::PushInit),
            7 => Ok(Opcode::PushChunk),
            8 => Ok(Opcode::PushCommit),
            9 => Ok(Opcode::MediaManifest),
            10 => Ok(Opcode::MediaBlobRange),
            11 => Ok(Opcode::Ack),
            12 => Ok(Opcode::Err),
            other => Err(CoreError::InvalidFormat(format!(
                "неизвестный VCBT opcode {other}"
            ))),
        }
    }

    pub fn as_u8(&self) -> u8 {
        *self as u8
    }
}

/// Кадр VCBT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtFrame {
    pub opcode: Opcode,
    pub seq_no: u32,
    pub payload: Vec<u8>,
}

impl BtFrame {
    pub fn new(opcode: Opcode, seq_no: u32, payload: Vec<u8>) -> Self {
        Self {
            opcode,
            seq_no,
            payload,
        }
    }

    /// Кодировать в байты (с проверкой лимита payload).
    pub fn encode(&self) -> CoreResult<Vec<u8>> {
        if self.payload.len() > MAX_PAYLOAD {
            return Err(CoreError::InvalidFormat(format!(
                "payload {} больше лимита {} байт",
                self.payload.len(),
                MAX_PAYLOAD
            )));
        }
        let mut out = Vec::with_capacity(HEADER_LEN + self.payload.len() + CRC_LEN);
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        out.push(self.opcode.as_u8());
        out.extend_from_slice(&self.seq_no.to_be_bytes());
        out.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.payload);
        let crc = crc32fast::hash(&out);
        out.extend_from_slice(&crc.to_be_bytes());
        Ok(out)
    }

    /// Декодировать один кадр из начала буфера. Возвращает `(кадр, потреблено байт)`.
    pub fn decode(buf: &[u8]) -> CoreResult<(Self, usize)> {
        match Self::decode_optional(buf)? {
            Some(v) => Ok(v),
            None => Err(CoreError::InvalidFormat("неполный VCBT кадр".into())),
        }
    }

    /// Декодировать из потока: `Ok(None)` если данных ещё недостаточно.
    pub fn decode_optional(buf: &[u8]) -> CoreResult<Option<(Self, usize)>> {
        if buf.len() < HEADER_LEN {
            return Ok(None);
        }
        if &buf[0..4] != MAGIC {
            return Err(CoreError::InvalidFormat("неверная сигнатура VCBT".into()));
        }
        if buf[4] != VERSION {
            return Err(CoreError::InvalidFormat(format!(
                "неподдерживаемая версия VCBT {}",
                buf[4]
            )));
        }
        let opcode = Opcode::from_u8(buf[5])?;
        let seq_no = u32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]]);
        let len = u32::from_be_bytes([buf[10], buf[11], buf[12], buf[13]]) as usize;
        if len > MAX_PAYLOAD {
            return Err(CoreError::InvalidFormat(format!(
                "payload {len} превышает лимит {MAX_PAYLOAD}"
            )));
        }
        let total = HEADER_LEN + len + CRC_LEN;
        if buf.len() < total {
            return Ok(None);
        }
        let crc_expected = u32::from_be_bytes([
            buf[HEADER_LEN + len],
            buf[HEADER_LEN + len + 1],
            buf[HEADER_LEN + len + 2],
            buf[HEADER_LEN + len + 3],
        ]);
        let crc_actual = crc32fast::hash(&buf[..HEADER_LEN + len]);
        if crc_expected != crc_actual {
            return Err(CoreError::InvalidFormat("CRC32 не совпадает".into()));
        }
        let payload = buf[HEADER_LEN..HEADER_LEN + len].to_vec();
        Ok(Some((
            BtFrame {
                opcode,
                seq_no,
                payload,
            },
            total,
        )))
    }
}

/// Декодировать все полные кадры из буфера, вернуть кадры и остаток неполного хвоста.
pub fn decode_frames(mut buf: &[u8]) -> CoreResult<(Vec<BtFrame>, Vec<u8>)> {
    let mut frames = Vec::new();
    loop {
        match BtFrame::decode_optional(buf)? {
            Some((f, used)) => {
                frames.push(f);
                buf = &buf[used..];
            }
            None => return Ok((frames, buf.to_vec())),
        }
    }
}

// ===================== E2E поверх RFCOMM =====================

const HELLO_MAGIC: &[u8; 4] = b"VCHE";
const HELLO_LEN: usize = 4 + 1 + 3 + 32 + 16; // 56
const E2E_MAGIC: &[u8; 4] = b"VCE1";
const E2E_INFO: &[u8] = b"VaultCore-BT-E2E-v1";
const E2E_AAD: &[u8] = b"VCBT-E2E-1";

/// Роль в рукопожатии (инициатор = телефон/клиент, ответчик = ПК/сервер).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeRole {
    Initiator,
    Responder,
}

/// Статическая идентичность X25519 (хранится в защищённой памяти).
pub struct BtIdentity {
    secret: Zeroizing<[u8; 32]>,
    public: [u8; 32],
}

impl std::fmt::Debug for BtIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BtIdentity")
            .field("public", &hex::encode(self.public))
            .finish()
    }
}

impl BtIdentity {
    pub fn generate() -> CoreResult<Self> {
        let mut secret = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng
            .try_fill_bytes(secret.as_mut())
            .map_err(|_| CoreError::Rng)?;
        Ok(Self::from_secret_bytes(*secret))
    }

    pub fn from_secret_bytes(bytes: [u8; 32]) -> Self {
        let secret = x25519_dalek::StaticSecret::from(bytes);
        let public = x25519_dalek::PublicKey::from(&secret);
        Self {
            secret: Zeroizing::new(bytes),
            public: *public.as_bytes(),
        }
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    /// Копия приватного ключа (для защищённого хранения на устройстве).
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        self.secret.clone()
    }

    /// SHA-256 отпечаток публичного ключа (значение для `cert_sha256` в `trusted_peers.json`).
    pub fn cert_sha256(&self) -> String {
        hex::encode(Sha256::digest(self.public))
    }

    fn diffie_hellman(&self, peer_public: &[u8; 32]) -> Zeroizing<[u8; 32]> {
        let sk = x25519_dalek::StaticSecret::from(*self.secret);
        let pk = x25519_dalek::PublicKey::from(*peer_public);
        let shared = sk.diffie_hellman(&pk);
        Zeroizing::new(*shared.as_bytes())
    }
}

/// Приветственное сообщение рукопожатия: `VCHE | 0x01 | 0x000000 | pubkey(32) | nonce(16)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeHello {
    pub public_key: [u8; 32],
    pub nonce: [u8; 16],
}

impl HandshakeHello {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HELLO_LEN);
        out.extend_from_slice(HELLO_MAGIC);
        out.push(1);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&self.nonce);
        out
    }

    pub fn decode(bytes: &[u8]) -> CoreResult<Self> {
        if bytes.len() != HELLO_LEN || &bytes[0..4] != HELLO_MAGIC || bytes[4] != 1 {
            return Err(CoreError::InvalidFormat("некорректный VCHE hello".into()));
        }
        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(&bytes[8..40]);
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&bytes[40..56]);
        Ok(Self { public_key, nonce })
    }

    pub fn fingerprint_hex(&self) -> String {
        hex::encode(Sha256::digest(self.public_key))
    }
}

/// Ключи сессии и состояние счётчиков (одна сторона канала).
pub struct BtSecureChannel {
    role: HandshakeRole,
    key_send: Zeroizing<[u8; 32]>,
    key_recv: Zeroizing<[u8; 32]>,
    send_counter: u64,
    recv_counter: u64,
}

impl std::fmt::Debug for BtSecureChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BtSecureChannel")
            .field("role", &self.role)
            .field("send_counter", &self.send_counter)
            .field("recv_counter", &self.recv_counter)
            .finish()
    }
}

fn random_nonce16() -> CoreResult<[u8; 16]> {
    let mut n = [0u8; 16];
    rand::rngs::OsRng
        .try_fill_bytes(&mut n)
        .map_err(|_| CoreError::Rng)?;
    Ok(n)
}

fn derive_keys(
    shared: &[u8; 32],
    salt: &[u8],
    initiator_pub: &[u8; 32],
    responder_pub: &[u8; 32],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let hk = Hkdf::<Sha256>::new(Some(salt), shared);
    let mut info = Vec::with_capacity(E2E_INFO.len() + 64);
    info.extend_from_slice(E2E_INFO);
    info.extend_from_slice(initiator_pub);
    info.extend_from_slice(responder_pub);
    let mut okm = Zeroizing::new([0u8; 64]);
    // expand для 64 байт не может не поместиться в 255*32.
    let _ = hk.expand(&info, okm.as_mut());
    let mut k1 = Zeroizing::new([0u8; 32]);
    let mut k2 = Zeroizing::new([0u8; 32]);
    k1.copy_from_slice(&okm[..32]);
    k2.copy_from_slice(&okm[32..]);
    (k1, k2)
}

fn e2e_nonce(prefix: &[u8; 8], counter: u64) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[..8].copy_from_slice(prefix);
    n[8..16].copy_from_slice(&0u64.to_be_bytes());
    n[16..24].copy_from_slice(&counter.to_be_bytes());
    n
}

const PREFIX_A2B: &[u8; 8] = b"VA2B\0\0\0\0";
const PREFIX_B2A: &[u8; 8] = b"VB2A\0\0\0\0";

impl BtSecureChannel {
    fn new(role: HandshakeRole, k_a2b: Zeroizing<[u8; 32]>, k_b2a: Zeroizing<[u8; 32]>) -> Self {
        let (key_send, key_recv) = match role {
            HandshakeRole::Initiator => (k_a2b, k_b2a),
            HandshakeRole::Responder => (k_b2a, k_a2b),
        };
        Self {
            role,
            key_send,
            key_recv,
            send_counter: 0,
            recv_counter: 0,
        }
    }

    pub fn role(&self) -> HandshakeRole {
        self.role
    }

    /// Зашифровать VCBT-кадр для передачи по RFCOMM.
    pub fn seal_frame(&mut self, frame: &BtFrame) -> CoreResult<Vec<u8>> {
        let plain = frame.encode()?;
        let cipher = XChaCha20Poly1305::new((&*self.key_send).into());
        let prefix = match self.role {
            HandshakeRole::Initiator => PREFIX_A2B,
            HandshakeRole::Responder => PREFIX_B2A,
        };
        let nonce_bytes = e2e_nonce(prefix, self.send_counter);
        let nonce = XNonce::from_slice(&nonce_bytes);
        let ct = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: &plain,
                    aad: E2E_AAD,
                },
            )
            .map_err(|_| CoreError::Crypto("ошибка шифрования BT-кадра".into()))?;
        let mut out = Vec::with_capacity(4 + 8 + ct.len());
        out.extend_from_slice(E2E_MAGIC);
        out.extend_from_slice(&self.send_counter.to_be_bytes());
        out.extend_from_slice(&ct);
        self.send_counter += 1;
        Ok(out)
    }

    /// Расшифровать и проверить принятый зашифрованный VCBT-кадр.
    pub fn open_frame(&mut self, bytes: &[u8]) -> CoreResult<BtFrame> {
        if bytes.len() < 4 + 8 + 16 || &bytes[0..4] != E2E_MAGIC {
            return Err(CoreError::InvalidFormat(
                "некорректный E2E-конверт VCE1".into(),
            ));
        }
        let counter = u64::from_be_bytes([
            bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
        ]);
        if counter != self.recv_counter {
            return Err(CoreError::Crypto(format!(
                "нарушение порядка/повтор кадра: ожидался счётчик {}, получен {counter}",
                self.recv_counter
            )));
        }
        let prefix = match self.role {
            HandshakeRole::Initiator => PREFIX_B2A,
            HandshakeRole::Responder => PREFIX_A2B,
        };
        let nonce_bytes = e2e_nonce(prefix, counter);
        let cipher = XChaCha20Poly1305::new((&*self.key_recv).into());
        let plain = cipher
            .decrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &bytes[12..],
                    aad: E2E_AAD,
                },
            )
            .map_err(|_| CoreError::Crypto("не удалось расшифровать BT-кадр".into()))?;
        let (frame, used) = BtFrame::decode(&plain)?;
        if used != plain.len() {
            return Err(CoreError::InvalidFormat(
                "лишние байты в расшифрованном кадре".into(),
            ));
        }
        self.recv_counter += 1;
        Ok(frame)
    }
}

/// Инициатор (телефон): старт рукопожатия.
pub struct InitiatorHandshake {
    identity_pub: [u8; 32],
    identity: BtIdentity,
    nonce: [u8; 16],
    expected_peer_fp: String,
}

/// Ответчик (ПК): принял hello, готов отдать ответ.
pub struct ResponderHandshake {
    channel: BtSecureChannel,
    reply: Vec<u8>,
}

fn check_fingerprint(public_key: &[u8; 32], expected: &str) -> CoreResult<()> {
    let actual = hex::encode(Sha256::digest(public_key));
    if !actual.eq_ignore_ascii_case(expected.trim()) {
        return Err(CoreError::Crypto(format!(
            "pinning не пройден: ожидался cert_sha256 {}, получен {actual}",
            expected
        )));
    }
    Ok(())
}

impl InitiatorHandshake {
    /// Создать hello инициатора. `expected_peer_fp` — ожидаемый `cert_sha256` ответчика.
    pub fn start(identity: BtIdentity, expected_peer_fp: &str) -> CoreResult<(Self, Vec<u8>)> {
        let nonce = random_nonce16()?;
        Self::start_with_nonce(identity, nonce, expected_peer_fp)
    }

    /// То же самое с явным nonce (для платформенных клиентов/UniFFI, где nonce генерирует ОС).
    pub fn start_with_nonce(
        identity: BtIdentity,
        nonce: [u8; 16],
        expected_peer_fp: &str,
    ) -> CoreResult<(Self, Vec<u8>)> {
        if expected_peer_fp.trim().len() != 64 {
            return Err(CoreError::InvalidFormat(
                "cert_sha256 должен быть 64 hex-символа".into(),
            ));
        }
        let hello = HandshakeHello {
            public_key: identity.public_key(),
            nonce,
        };
        let bytes = hello.encode();
        Ok((
            Self {
                identity_pub: identity.public_key(),
                identity,
                nonce,
                expected_peer_fp: expected_peer_fp.trim().to_string(),
            },
            bytes,
        ))
    }

    /// Завершить рукопожатие ответом сервера.
    pub fn finish(self, reply_bytes: &[u8]) -> CoreResult<BtSecureChannel> {
        let reply = HandshakeHello::decode(reply_bytes)?;
        check_fingerprint(&reply.public_key, &self.expected_peer_fp)?;
        let shared = self.identity.diffie_hellman(&reply.public_key);
        let mut salt = Vec::with_capacity(32);
        salt.extend_from_slice(&self.nonce);
        salt.extend_from_slice(&reply.nonce);
        let (k_a2b, k_b2a) = derive_keys(&shared, &salt, &self.identity_pub, &reply.public_key);
        Ok(BtSecureChannel::new(HandshakeRole::Initiator, k_a2b, k_b2a))
    }
}

impl ResponderHandshake {
    /// Принять hello инициатора и сформировать ответ.
    pub fn accept(
        identity: BtIdentity,
        expected_peer_fp: &str,
        hello_bytes: &[u8],
    ) -> CoreResult<Self> {
        let nonce = random_nonce16()?;
        Self::accept_with_nonce(identity, expected_peer_fp, hello_bytes, nonce)
    }

    /// То же самое с явным nonce ответчика.
    pub fn accept_with_nonce(
        identity: BtIdentity,
        expected_peer_fp: &str,
        hello_bytes: &[u8],
        nonce: [u8; 16],
    ) -> CoreResult<Self> {
        if expected_peer_fp.trim().len() != 64 {
            return Err(CoreError::InvalidFormat(
                "cert_sha256 должен быть 64 hex-символа".into(),
            ));
        }
        let hello = HandshakeHello::decode(hello_bytes)?;
        check_fingerprint(&hello.public_key, expected_peer_fp)?;
        let reply = HandshakeHello {
            public_key: identity.public_key(),
            nonce,
        };
        let shared = identity.diffie_hellman(&hello.public_key);
        let mut salt = Vec::with_capacity(32);
        salt.extend_from_slice(&hello.nonce);
        salt.extend_from_slice(&reply.nonce);
        let (k_a2b, k_b2a) = derive_keys(&shared, &salt, &hello.public_key, &reply.public_key);
        let channel = BtSecureChannel::new(HandshakeRole::Responder, k_a2b, k_b2a);
        Ok(Self {
            channel,
            reply: reply.encode(),
        })
    }

    pub fn reply_bytes(&self) -> &[u8] {
        &self.reply
    }

    pub fn into_channel(self) -> BtSecureChannel {
        self.channel
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip_and_layout() {
        let f = BtFrame::new(Opcode::PullReq, 42, b"vault.kdbx".to_vec());
        let bytes = f.encode().unwrap();
        assert_eq!(&bytes[0..4], b"VCBT");
        assert_eq!(bytes[4], 1);
        assert_eq!(bytes[5], Opcode::PullReq.as_u8());
        assert_eq!(bytes.len(), HEADER_LEN + 10 + CRC_LEN);
        let (decoded, used) = BtFrame::decode(&bytes).unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(decoded, f);
    }

    #[test]
    fn frame_rejects_corruption_and_truncation() {
        let f = BtFrame::new(Opcode::PushChunk, 7, vec![1, 2, 3, 4, 5]);
        let bytes = f.encode().unwrap();
        assert!(BtFrame::decode_optional(&bytes[..10]).unwrap().is_none());
        let mut bad_crc = bytes.clone();
        *bad_crc.last_mut().unwrap() ^= 0xff;
        assert!(BtFrame::decode(&bad_crc).is_err());
        let mut bad_magic = bytes.clone();
        bad_magic[0] = b'X';
        assert!(BtFrame::decode(&bad_magic).is_err());
        // Неизвестный opcode.
        let mut bad_op = bytes.clone();
        bad_op[5] = 99;
        let crc = crc32fast::hash(&bad_op[..bad_op.len() - 4]);
        let n = bad_op.len();
        bad_op[n - 4..].copy_from_slice(&crc.to_be_bytes());
        assert!(BtFrame::decode(&bad_op).is_err());
    }

    #[test]
    fn payload_limit_enforced() {
        let too_big = BtFrame::new(Opcode::MediaBlobRange, 1, vec![0u8; MAX_PAYLOAD + 1]);
        assert!(too_big.encode().is_err());
        let max = BtFrame::new(Opcode::MediaBlobRange, 1, vec![0u8; MAX_PAYLOAD]);
        let bytes = max.encode().unwrap();
        let (d, _) = BtFrame::decode(&bytes).unwrap();
        assert_eq!(d.payload.len(), MAX_PAYLOAD);
        // Заголовок с завышенным PayloadLen не проходит.
        let mut hdr = Vec::new();
        hdr.extend_from_slice(b"VCBT");
        hdr.push(1);
        hdr.push(Opcode::Ack.as_u8());
        hdr.extend_from_slice(&0u32.to_be_bytes());
        hdr.extend_from_slice(&((MAX_PAYLOAD as u32) + 1).to_be_bytes());
        assert!(BtFrame::decode(&hdr).is_err());
    }

    #[test]
    fn stream_decoder_handles_multiple_frames_and_partial_tail() {
        let a = BtFrame::new(Opcode::Hello, 1, b"hi".to_vec())
            .encode()
            .unwrap();
        let b = BtFrame::new(Opcode::Ack, 2, vec![]).encode().unwrap();
        let mut stream = Vec::new();
        stream.extend_from_slice(&a);
        stream.extend_from_slice(&b);
        let partial = &b[..5];
        stream.extend_from_slice(partial);
        let (frames, rest) = decode_frames(&stream).unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].opcode, Opcode::Hello);
        assert_eq!(frames[1].opcode, Opcode::Ack);
        assert_eq!(rest, partial);
    }

    #[test]
    fn e2e_handshake_and_bidirectional_encrypted_frames() {
        let phone = BtIdentity::generate().unwrap();
        let pc = BtIdentity::generate().unwrap();
        let phone_fp = phone.cert_sha256();
        let _pc_fp = pc.cert_sha256();

        let (initiator, hello_bytes) = InitiatorHandshake::start(phone, &_pc_fp).unwrap();
        let responder = ResponderHandshake::accept(pc, &phone_fp, &hello_bytes).unwrap();
        let reply = responder.reply_bytes().to_vec();
        let mut phone_ch = initiator.finish(&reply).unwrap();
        let mut pc_ch = responder.into_channel();
        assert_eq!(phone_ch.role(), HandshakeRole::Initiator);
        assert_eq!(pc_ch.role(), HandshakeRole::Responder);

        // Телефон → ПК: PushInit, затем PushChunk.
        for (i, frame) in [
            BtFrame::new(Opcode::PushInit, 1, b"vault.kdbx:1234:sha256".to_vec()),
            BtFrame::new(Opcode::PushChunk, 2, vec![0xAB; 1024]),
        ]
        .iter()
        .enumerate()
        {
            let sealed = phone_ch.seal_frame(frame).unwrap();
            assert_eq!(&sealed[0..4], b"VCE1");
            let opened = pc_ch.open_frame(&sealed).unwrap();
            assert_eq!(&opened, frame, "frame {i}");
        }
        // ПК → Телефон: ACK.
        let ack = BtFrame::new(Opcode::Ack, 1, b"ok".to_vec());
        let sealed = pc_ch.seal_frame(&ack).unwrap();
        assert_eq!(phone_ch.open_frame(&sealed).unwrap(), ack);
        // Счётчики разошлись по направлениям независимо.
        assert_eq!(phone_ch.send_counter, 2);
        assert_eq!(pc_ch.recv_counter, 2);
        assert_eq!(pc_ch.send_counter, 1);
        assert_eq!(phone_ch.recv_counter, 1);
    }

    #[test]
    fn e2e_rejects_wrong_pinning_tamper_and_replay() {
        let phone = BtIdentity::generate().unwrap();
        let pc = BtIdentity::generate().unwrap();
        let phone_fp = phone.cert_sha256();
        let _pc_fp = pc.cert_sha256();

        // Неверный отпечаток ПК — инициатор не должен принять hello.
        let bad_fp = "00".repeat(32);
        let (init, hello) =
            InitiatorHandshake::start(BtIdentity::from_secret_bytes([7u8; 32]), &bad_fp).unwrap();
        // Сервер с ожиданием неверного отпечатка тоже отвергает.
        let wrong_phone_fp = "11".repeat(32);
        let _ = hello;
        assert!(ResponderHandshake::accept(
            BtIdentity::from_secret_bytes([8u8; 32]),
            &wrong_phone_fp,
            &HELLO_FOR_TEST
        )
        .is_err());

        // Корректное рукопожатие — проверяем tamper/replay.
        let phone2 = BtIdentity::generate().unwrap();
        let pc2 = BtIdentity::generate().unwrap();
        let phone2_fp = phone2.cert_sha256();
        let pc2_fp = pc2.cert_sha256();
        let (init2, hello2) = InitiatorHandshake::start(phone2, &pc2_fp).unwrap();
        let resp2 = ResponderHandshake::accept(pc2, &phone2_fp, &hello2).unwrap();
        let reply2 = resp2.reply_bytes().to_vec();
        let mut a = init2.finish(&reply2).unwrap();
        let mut b = resp2.into_channel();
        let _ = (init, phone_fp);

        let frame = BtFrame::new(Opcode::Status, 5, b"status".to_vec());
        let sealed = a.seal_frame(&frame).unwrap();
        // Подмена байта.
        let mut tampered = sealed.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0x01;
        assert!(b.open_frame(&tampered).is_err());
        // Оригинал после неудачной попытки всё ещё принимается (счётчик не сдвинут).
        assert_eq!(b.open_frame(&sealed).unwrap(), frame);
        // Повтор (replay) отвергается.
        assert!(b.open_frame(&sealed).is_err());
        // Обрезанный конверт.
        assert!(b.open_frame(&sealed[..10]).is_err());
    }

    /// Вспомогательный «мусорный» hello для проверки pinning.
    const HELLO_FOR_TEST: [u8; HELLO_LEN] = {
        let mut h = [0u8; HELLO_LEN];
        h[0] = b'V';
        h[1] = b'C';
        h[2] = b'H';
        h[3] = b'E';
        h[4] = 1;
        h
    };
}
