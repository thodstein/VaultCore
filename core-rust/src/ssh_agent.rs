//! SSH-агент VaultCore: протокол `ssh-agent` (draft-miller-ssh-agent) поверх локального
//! транспорта (named pipe на Windows, Unix-сокет `SSH_AUTH_SOCK` на POSIX).
//!
//! Ключи берутся из записей KDBX типа `ssh_key` (`VaultCore.SSH.PrivateKey` в формате
//! OpenSSH, опциональная парольная фраза и флаг `VaultCore.SSH.AutoLoad`).
//! Поддерживаются Ed25519, ECDSA P-256/P-384/P-521 и RSA (включая `rsa-sha2-256/512`).

use crate::kdbx::EntryView;
use crate::schema::*;
use signature::Signer;
use ssh_key::private::KeypairData;
use ssh_key::{Algorithm, HashAlg, PrivateKey};
use std::io::{ErrorKind, Read, Write};
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::sync::Arc;

pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENT_SUCCESS: u8 = 6;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
pub const SSH_AGENTC_EXTENSION: u8 = 27;

/// Флаг запроса подписи: RSA с SHA-256 (`rsa-sha2-256`).
pub const SSH_AGENT_RSA_SHA2_256: u32 = 0x02;
/// Флаг запроса подписи: RSA с SHA-512 (`rsa-sha2-512`).
pub const SSH_AGENT_RSA_SHA2_512: u32 = 0x04;

/// Максимальный размер кадра запроса агента (защита от переполнения памяти).
pub const MAX_AGENT_MESSAGE: usize = 256 * 1024;

/// Ключ агента, готовый к подписи.
pub struct SshAgentKey {
    comment: String,
    public_blob: Vec<u8>,
    private: PrivateKey,
}

impl SshAgentKey {
    /// Разобрать приватный ключ OpenSSH (в т.ч. зашифрованный парольной фразой).
    pub fn from_fields(
        private_key: &str,
        passphrase: Option<&str>,
        comment: &str,
    ) -> Result<Self, String> {
        let text = private_key.trim();
        if text.is_empty() {
            return Err("пустой приватный ключ SSH".into());
        }
        let mut key = PrivateKey::from_openssh(text)
            .map_err(|e| format!("разбор приватного ключа SSH: {e}"))?;
        if key.is_encrypted() {
            let pass = passphrase.unwrap_or("");
            if pass.is_empty() {
                return Err("ключ SSH зашифрован, но парольная фраза не задана".into());
            }
            key = key
                .decrypt(pass.as_bytes())
                .map_err(|e| format!("расшифровка ключа SSH: {e}"))?;
        }
        let public_blob = key
            .public_key()
            .to_bytes()
            .map_err(|e| format!("публичный ключ SSH: {e}"))?;
        Ok(Self {
            comment: comment.to_string(),
            public_blob,
            private: key,
        })
    }

    pub fn comment(&self) -> &str {
        &self.comment
    }

    pub fn public_blob(&self) -> &[u8] {
        &self.public_blob
    }

    /// Алгоритм ключа в нотации SSH (`ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256`, ...).
    pub fn algorithm(&self) -> String {
        self.private.algorithm().to_string()
    }

    /// Подписать данные с учётом флагов `SSH_AGENTC_SIGN_REQUEST`.
    /// Возвращает SSH-wire блок подписи: `string algorithm || string signature`.
    pub fn sign_blob(&self, data: &[u8], flags: u32) -> Result<Vec<u8>, String> {
        let signature = match self.private.key_data() {
            KeypairData::Rsa(rsa_key) => {
                let hash = if flags & SSH_AGENT_RSA_SHA2_512 != 0 {
                    Some(HashAlg::Sha512)
                } else if flags & SSH_AGENT_RSA_SHA2_256 != 0 {
                    Some(HashAlg::Sha256)
                } else {
                    None
                };
                (rsa_key, hash)
                    .try_sign(data)
                    .map_err(|e| format!("подпись RSA: {e}"))?
            }
            _ => self
                .private
                .try_sign(data)
                .map_err(|e| format!("подпись SSH: {e}"))?,
        };
        let mut out = Vec::with_capacity(16 + signature.as_bytes().len());
        put_string(&mut out, signature.algorithm().to_string().as_bytes());
        put_string(&mut out, signature.as_bytes());
        Ok(out)
    }
}

impl std::fmt::Debug for SshAgentKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshAgentKey")
            .field("comment", &self.comment)
            .field("algorithm", &self.algorithm())
            .finish()
    }
}

/// Собрать ключи агента из записей хранилища (учитывая `VaultCore.SSH.AutoLoad`).
pub fn keys_from_entries(entries: &[EntryView]) -> Vec<SshAgentKey> {
    let mut keys = Vec::new();
    for entry in entries {
        let private = entry
            .fields
            .get(F_SSH_PRIVATE_KEY)
            .map(String::as_str)
            .unwrap_or("");
        if private.trim().is_empty() {
            continue;
        }
        if entry.entry_type != EntryType::SshKey.as_str()
            && !entry.fields.contains_key(F_SSH_PUBLIC_KEY)
        {
            continue;
        }
        let autoload = entry
            .fields
            .get(F_SSH_AUTOLOAD)
            .map(|s| s.trim().eq_ignore_ascii_case("true"))
            .unwrap_or(true);
        if !autoload {
            continue;
        }
        let passphrase = entry.fields.get(F_SSH_PASSPHRASE).map(String::as_str);
        let comment = if entry.title.trim().is_empty() {
            entry.username.clone()
        } else {
            entry.title.clone()
        };
        if let Ok(key) = SshAgentKey::from_fields(private, passphrase, &comment) {
            keys.push(key);
        }
    }
    keys
}

/// Проверить запись SSH-ключа (для UI): возвращает алгоритм и отпечаток публичного ключа.
pub fn describe_entry(entry: &EntryView) -> Result<(String, String), String> {
    let private = entry
        .fields
        .get(F_SSH_PRIVATE_KEY)
        .map(String::as_str)
        .unwrap_or("");
    let passphrase = entry.fields.get(F_SSH_PASSPHRASE).map(String::as_str);
    let key = SshAgentKey::from_fields(private, passphrase, &entry.title)?;
    let algorithm = key.algorithm();
    let blob = key.public_blob().to_vec();
    let fingerprint = ssh_key::PublicKey::from_bytes(&blob)
        .map(|p| p.fingerprint(HashAlg::Sha256).to_string())
        .unwrap_or_else(|_| "-".into());
    Ok((algorithm, fingerprint))
}

// ===================== SSH wire-кодирование =====================

fn put_u32(buf: &mut Vec<u8>, value: u32) {
    buf.extend_from_slice(&value.to_be_bytes());
}

fn put_string(buf: &mut Vec<u8>, data: &[u8]) {
    put_u32(buf, data.len() as u32);
    buf.extend_from_slice(data);
}

struct WireReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn u8(&mut self) -> Result<u8, String> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| "усечённый запрос агента".to_string())?;
        self.pos += 1;
        Ok(b)
    }

    fn u32(&mut self) -> Result<u32, String> {
        let end = self.pos + 4;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| "усечённый запрос агента".to_string())?;
        let mut arr = [0u8; 4];
        arr.copy_from_slice(slice);
        self.pos = end;
        Ok(u32::from_be_bytes(arr))
    }

    fn string(&mut self) -> Result<&'a [u8], String> {
        let len = self.u32()? as usize;
        if len > MAX_AGENT_MESSAGE {
            return Err("слишком длинное поле запроса агента".into());
        }
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "переполнение длины поля".to_string())?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| "усечённое поле запроса агента".to_string())?;
        self.pos = end;
        Ok(slice)
    }

    fn finish(&self) -> Result<(), String> {
        if self.pos == self.data.len() {
            Ok(())
        } else {
            Err("лишние байты в запросе агента".into())
        }
    }
}

fn failure() -> Vec<u8> {
    vec![SSH_AGENT_FAILURE]
}

/// Обработать один запрос протокола `ssh-agent`.
///
/// Поддерживаются `SSH_AGENTC_REQUEST_IDENTITIES` (11) и `SSH_AGENTC_SIGN_REQUEST` (13).
/// Неизвестные или некорректные запросы получают `SSH_AGENT_FAILURE` (5).
pub fn handle_agent_request(keys: &[SshAgentKey], request: &[u8]) -> Vec<u8> {
    let mut reader = WireReader::new(request);
    let Ok(kind) = reader.u8() else {
        return failure();
    };
    match kind {
        SSH_AGENTC_REQUEST_IDENTITIES => {
            if reader.finish().is_err() {
                return failure();
            }
            let mut out = vec![SSH_AGENT_IDENTITIES_ANSWER];
            put_u32(&mut out, keys.len() as u32);
            for key in keys {
                put_string(&mut out, key.public_blob());
                put_string(&mut out, key.comment().as_bytes());
            }
            out
        }
        SSH_AGENTC_SIGN_REQUEST => {
            let (Ok(key_blob), Ok(data), Ok(flags), Ok(())) = (
                reader.string().map(|s| s.to_vec()),
                reader.string().map(|s| s.to_vec()),
                reader.u32(),
                reader.finish(),
            ) else {
                return failure();
            };
            let Some(key) = keys.iter().find(|k| k.public_blob() == key_blob.as_slice()) else {
                return failure();
            };
            match key.sign_blob(&data, flags) {
                Ok(sig_blob) => {
                    let mut out = vec![SSH_AGENT_SIGN_RESPONSE];
                    put_string(&mut out, &sig_blob);
                    out
                }
                Err(_) => failure(),
            }
        }
        _ => failure(),
    }
}

/// Обслуживать один поток агента: кадры `[u32 BE длина][запрос]` → `[u32 BE длина][ответ]`.
pub fn process_agent_stream<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    keys: &[SshAgentKey],
) -> std::io::Result<()> {
    loop {
        let mut len_buf = [0u8; 4];
        match reader.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_AGENT_MESSAGE {
            return Ok(());
        }
        let mut request = vec![0u8; len];
        reader.read_exact(&mut request)?;
        let response = handle_agent_request(keys, &request);
        writer.write_all(&(response.len() as u32).to_be_bytes())?;
        writer.write_all(&response)?;
        writer.flush()?;
    }
}

/// Проверить SSH-блок подписи (для тестов и самопроверки): `string alg || string sig`.
pub fn verify_signature_blob(
    public_blob: &[u8],
    data: &[u8],
    signature_blob: &[u8],
) -> Result<(), String> {
    let public = ssh_key::PublicKey::from_bytes(public_blob)
        .map_err(|e| format!("публичный ключ SSH: {e}"))?;
    let mut r = WireReader::new(signature_blob);
    let alg_bytes = r.string()?;
    let sig_bytes = r.string()?.to_vec();
    r.finish()?;
    let alg_str = std::str::from_utf8(alg_bytes).map_err(|e| e.to_string())?;
    let algorithm = Algorithm::new(alg_str).map_err(|e| format!("алгоритм подписи: {e}"))?;
    let signature =
        ssh_key::Signature::new(algorithm, sig_bytes).map_err(|e| format!("подпись SSH: {e}"))?;
    signature::Verifier::verify(&public, data, &signature)
        .map_err(|e| format!("проверка подписи SSH: {e}"))
}

/// Сервер агента на Unix-сокете (`SSH_AUTH_SOCK` на POSIX-стороне).
#[cfg(unix)]
pub fn serve_unix_socket(
    path: &std::path::Path,
    keys_provider: Arc<dyn Fn() -> Vec<SshAgentKey> + Send + Sync>,
    stop: Arc<AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    let listener = UnixListener::bind(path)?;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    listener.set_nonblocking(true)?;
    let socket_path = path.to_path_buf();
    let handle = std::thread::spawn(move || {
        while !stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let keys = keys_provider();
                    if let Ok(reader) = stream.try_clone() {
                        std::thread::spawn(move || {
                            let _ = process_agent_stream(reader, stream, &keys);
                        });
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(_) => break,
            }
        }
        let _ = std::fs::remove_file(socket_path);
    });
    Ok(handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn random_key(algorithm: Algorithm) -> SshAgentKey {
        let mut rng = ssh_key::rand_core::UnwrapErr(ssh_key::getrandom::SysRng);
        let key = PrivateKey::random(&mut rng, algorithm).unwrap();
        let openssh = key.to_openssh(ssh_key::LineEnding::LF).unwrap();
        SshAgentKey::from_fields(&openssh, None, "test-key").unwrap()
    }

    fn request_identities() -> Vec<u8> {
        vec![SSH_AGENTC_REQUEST_IDENTITIES]
    }

    fn request_sign(key_blob: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
        let mut req = vec![SSH_AGENTC_SIGN_REQUEST];
        put_string(&mut req, key_blob);
        put_string(&mut req, data);
        put_u32(&mut req, flags);
        req
    }

    #[test]
    fn identities_and_sign_ed25519_ecdsa_rsa() {
        let keys = vec![
            random_key(Algorithm::Ed25519),
            random_key(Algorithm::Ecdsa {
                curve: ssh_key::EcdsaCurve::NistP256,
            }),
            random_key(Algorithm::Rsa { hash: None }),
        ];
        let resp = handle_agent_request(&keys, &request_identities());
        assert_eq!(resp[0], SSH_AGENT_IDENTITIES_ANSWER);
        let mut r = WireReader::new(&resp[1..]);
        assert_eq!(r.u32().unwrap(), 3);
        let mut blobs = Vec::new();
        for expected in &keys {
            let blob = r.string().unwrap().to_vec();
            let comment = r.string().unwrap().to_vec();
            assert_eq!(blob, expected.public_blob());
            assert_eq!(comment, b"test-key");
            blobs.push(blob);
        }
        r.finish().unwrap();

        let data = b"vaultcore ssh-agent test payload";
        for (i, key) in keys.iter().enumerate() {
            let flags = if key.algorithm().starts_with("ssh-rsa") {
                SSH_AGENT_RSA_SHA2_256
            } else {
                0
            };
            let sign_resp =
                handle_agent_request(keys.as_slice(), &request_sign(&blobs[i], data, flags));
            assert_eq!(sign_resp[0], SSH_AGENT_SIGN_RESPONSE);
            let mut sr = WireReader::new(&sign_resp[1..]);
            let sig_blob = sr.string().unwrap();
            sr.finish().unwrap();
            verify_signature_blob(&blobs[i], data, sig_blob).unwrap();
            if key.algorithm().starts_with("ssh-rsa") {
                let mut rr = WireReader::new(sig_blob);
                assert_eq!(rr.string().unwrap(), b"rsa-sha2-256");
            }
        }

        // RSA-SHA2-512 выбирает соответствующий алгоритм.
        let rsa = &keys[2];
        let resp512 = handle_agent_request(
            keys.as_slice(),
            &request_sign(rsa.public_blob(), data, SSH_AGENT_RSA_SHA2_512),
        );
        let mut sr = WireReader::new(&resp512[1..]);
        let sig_blob = sr.string().unwrap();
        let mut rr = WireReader::new(sig_blob);
        assert_eq!(rr.string().unwrap(), b"rsa-sha2-512");
        verify_signature_blob(rsa.public_blob(), data, sig_blob).unwrap();
    }

    #[test]
    fn rejects_unknown_key_bad_frames_and_unknown_opcode() {
        let key = random_key(Algorithm::Ed25519);
        let keys = vec![key];
        let unknown = handle_agent_request(&keys, &[99, 1, 2, 3]);
        assert_eq!(unknown, vec![SSH_AGENT_FAILURE]);
        let truncated = handle_agent_request(&keys, &[SSH_AGENTC_SIGN_REQUEST, 0, 0]);
        assert_eq!(truncated, vec![SSH_AGENT_FAILURE]);
        let other_blob = random_key(Algorithm::Ed25519).public_blob().to_vec();
        let wrong_key = handle_agent_request(&keys, &request_sign(&other_blob, b"data", 0));
        assert_eq!(wrong_key, vec![SSH_AGENT_FAILURE]);
        let extra = handle_agent_request(&keys, &[SSH_AGENTC_REQUEST_IDENTITIES, 0]);
        assert_eq!(extra, vec![SSH_AGENT_FAILURE]);
        let empty: Vec<u8> = Vec::new();
        assert_eq!(handle_agent_request(&keys, &empty), vec![SSH_AGENT_FAILURE]);
    }

    #[test]
    fn encrypted_private_key_requires_passphrase() {
        let mut rng = ssh_key::rand_core::UnwrapErr(ssh_key::getrandom::SysRng);
        let key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let encrypted = key
            .encrypt(&mut rng, "correct horse battery staple")
            .unwrap();
        let pem = encrypted.to_openssh(ssh_key::LineEnding::LF).unwrap();
        assert!(SshAgentKey::from_fields(&pem, None, "c").is_err());
        assert!(SshAgentKey::from_fields(&pem, Some("wrong"), "c").is_err());
        let loaded =
            SshAgentKey::from_fields(&pem, Some("correct horse battery staple"), "c").unwrap();
        assert_eq!(loaded.public_blob(), key.public_key().to_bytes().unwrap());
    }

    #[test]
    fn stream_framing_roundtrip_and_keys_from_entries() {
        let key = random_key(Algorithm::Ed25519);
        let mut entries = Vec::new();
        let mut entry = crate::kdbx::EntryView {
            uuid: "u1".into(),
            group_uuid: String::new(),
            group_path: String::new(),
            title: "My SSH key".into(),
            username: "git".into(),
            password: String::new(),
            url: String::new(),
            notes: String::new(),
            otp: String::new(),
            entry_type: EntryType::SshKey.as_str().into(),
            tags: vec![],
            favorite: false,
            fields: std::collections::BTreeMap::new(),
            created: None,
            modified: None,
            history_count: 0,
            expires: false,
            expiry: None,
        };
        let openssh = key.private.to_openssh(ssh_key::LineEnding::LF).unwrap();
        entry
            .fields
            .insert(F_SSH_PRIVATE_KEY.into(), openssh.to_string());
        entry.fields.insert(F_SSH_AUTOLOAD.into(), "true".into());
        entries.push(entry);
        let collected = keys_from_entries(&entries);
        assert_eq!(collected.len(), 1);
        assert_eq!(collected[0].comment(), "My SSH key");
        the_stream(&collected[0]);
        // AutoLoad=false исключает ключ.
        entries[0]
            .fields
            .insert(F_SSH_AUTOLOAD.into(), "false".into());
        assert!(keys_from_entries(&entries).is_empty());
        let (alg, fp) = describe_entry(&entries[0]).unwrap();
        assert_eq!(alg, "ssh-ed25519");
        assert!(fp.starts_with("SHA256:"));
    }

    fn the_stream(key: &SshAgentKey) {
        let mut input = Vec::new();
        let req = request_identities();
        input.extend_from_slice(&(req.len() as u32).to_be_bytes());
        input.extend_from_slice(&req);
        let mut output = Vec::new();
        process_agent_stream(
            std::io::Cursor::new(input),
            &mut output,
            std::slice::from_ref(key),
        )
        .unwrap();
        assert_eq!(output[0..4], (output.len() as u32 - 4).to_be_bytes());
        assert_eq!(output[4], SSH_AGENT_IDENTITIES_ANSWER);
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_serves_identities() {
        use std::os::unix::net::UnixStream;
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("agent.sock");
        let key = random_key(Algorithm::Ed25519);
        let blob = key.public_blob().to_vec();
        let openssh = key
            .private
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap()
            .to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let handle = serve_unix_socket(
            &sock,
            Arc::new(move || vec![SshAgentKey::from_fields(&openssh, None, "unix").unwrap()]),
            stop.clone(),
        )
        .unwrap();
        let mut stream = UnixStream::connect(&sock).unwrap();
        let req = request_identities();
        stream.write_all(&(req.len() as u32).to_be_bytes()).unwrap();
        stream.write_all(&req).unwrap();
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).unwrap();
        let mut resp = vec![0u8; u32::from_be_bytes(len_buf) as usize];
        stream.read_exact(&mut resp).unwrap();
        assert_eq!(resp[0], SSH_AGENT_IDENTITIES_ANSWER);
        let mut r = WireReader::new(&resp[1..]);
        assert_eq!(r.u32().unwrap(), 1);
        assert_eq!(r.string().unwrap(), blob.as_slice());
        drop(stream);
        stop.store(true, Ordering::SeqCst);
        let _ = handle.join();
    }
}
