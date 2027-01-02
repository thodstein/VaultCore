//! Локальные SSH- и GPG-агенты VaultCore для Windows: named pipes.
//!
//! SSH-агент совместим с протоколом `ssh-agent` (OpenSSH): по умолчанию слушает
//! `\\.\pipe\openssh-ssh-agent`, при занятости — `\\.\pipe\vaultcore-ssh-agent`.
//! GPG-агент говорит на подмножестве Assuan (`gpg-agent`) через `\\.\pipe\vaultcore-gpg-agent`.
//! Ключи читаются из открытого хранилища при каждом подключении.

use core_rust::gpg_agent::GpgAgentKey;
use core_rust::ssh_agent::SshAgentKey;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

pub const SSH_PIPE_DEFAULT: &str = "openssh-ssh-agent";
pub const SSH_PIPE_FALLBACK: &str = "vaultcore-ssh-agent";
pub const GPG_PIPE_DEFAULT: &str = "vaultcore-gpg-agent";

pub type SshKeysProvider = Arc<dyn Fn() -> Vec<SshAgentKey> + Send + Sync>;
pub type GpgKeysProvider = Arc<dyn Fn() -> Vec<GpgAgentKey> + Send + Sync>;

struct PipeWorker {
    name: String,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl PipeWorker {
    fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        wake_pipe(&self.name);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for PipeWorker {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Запущенные агенты SSH и GPG.
pub struct AgentServer {
    ssh: Option<PipeWorker>,
    gpg: Option<PipeWorker>,
}

impl AgentServer {
    /// Имена pipe'ов, которые реально удалось открыть.
    pub fn pipe_names(&self) -> (Option<String>, Option<String>) {
        (
            self.ssh.as_ref().map(|w| w.name.clone()),
            self.gpg.as_ref().map(|w| w.name.clone()),
        )
    }
}

/// Запустить оба агента. Если SSH-pipe `openssh-ssh-agent` занят (служба Windows),
/// используется альтернативный `vaultcore-ssh-agent`.
pub fn start(
    ssh_provider: SshKeysProvider,
    gpg_provider: GpgKeysProvider,
) -> Result<AgentServer, String> {
    let ssh = match start_ssh_pipe(SSH_PIPE_DEFAULT, ssh_provider.clone()) {
        Ok(worker) => Some(worker),
        Err(_) => Some(start_ssh_pipe(SSH_PIPE_FALLBACK, ssh_provider)?),
    };
    let gpg = Some(start_gpg_pipe(GPG_PIPE_DEFAULT, gpg_provider)?);
    Ok(AgentServer { ssh, gpg })
}

/// Запустить SSH-агент на заданном имени pipe (без префикса `\\.\pipe\`).
fn start_ssh_pipe(name: &str, provider: SshKeysProvider) -> Result<PipeWorker, String> {
    #[cfg(windows)]
    {
        start_pipe_worker(name, move |pipe| {
            let keys = provider();
            let reader = &pipe;
            let writer = &pipe;
            let _ = core_rust::ssh_agent::process_agent_stream(reader, writer, &keys);
        })
    }
    #[cfg(not(windows))]
    {
        let _ = (name, provider);
        Err("named pipes доступны только на Windows".into())
    }
}

/// Запустить GPG-агент на заданном имени pipe.
fn start_gpg_pipe(name: &str, provider: GpgKeysProvider) -> Result<PipeWorker, String> {
    #[cfg(windows)]
    {
        start_pipe_worker(name, move |pipe| {
            let keys = provider();
            let reader = std::io::BufReader::new(&pipe);
            let writer = &pipe;
            let _ = core_rust::gpg_agent::process_assuan_stream(reader, writer, &keys);
        })
    }
    #[cfg(not(windows))]
    {
        let _ = (name, provider);
        Err("named pipes доступны только на Windows".into())
    }
}

// ===================== Windows named pipes =====================

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::io::{self, Read, Write};
    use std::os::windows::io::AsRawHandle;
    use std::ptr;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_CONNECTED, HANDLE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FlushFileBuffers, ReadFile, WriteFile, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    pub const PIPE_PREFIX: &str = r"\\.\pipe\";

    pub struct PipeServer {
        pub handle: HANDLE,
    }

    // HANDLE — сырой указатель; владение экземпляром pipe передаётся между потоками.
    unsafe impl Send for PipeServer {}

    impl PipeServer {
        pub fn create(short_name: &str) -> io::Result<Self> {
            let name = format!("{PIPE_PREFIX}{short_name}");
            let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            let handle = unsafe {
                CreateNamedPipeW(
                    wide.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    PIPE_UNLIMITED_INSTANCES,
                    64 * 1024,
                    64 * 1024,
                    0,
                    ptr::null(),
                )
            };
            if handle.is_null() || handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { handle })
        }

        /// Ждать подключения клиента (блокирующе).
        pub fn connect(&self) -> io::Result<()> {
            let ok = unsafe { ConnectNamedPipe(self.handle, ptr::null_mut()) };
            if ok != 0 {
                return Ok(());
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_PIPE_CONNECTED {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(err as i32))
            }
        }
    }

    impl Drop for PipeServer {
        fn drop(&mut self) {
            unsafe {
                DisconnectNamedPipe(self.handle);
                CloseHandle(self.handle);
            }
        }
    }

    pub struct PipeIo {
        handle: HANDLE,
    }

    impl PipeIo {
        pub fn new(handle: HANDLE) -> Self {
            Self { handle }
        }
    }

    // Чтение/запись раздельного направления; используется последовательно одним потоком.
    unsafe impl Send for PipeIo {}

    impl Read for &PipeIo {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let mut read: u32 = 0;
            let ok = unsafe {
                ReadFile(
                    self.handle,
                    buf.as_mut_ptr(),
                    buf.len().min(u32::MAX as usize) as u32,
                    &mut read,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
                    return Ok(0);
                }
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            Ok(read as usize)
        }
    }

    impl Write for &PipeIo {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let mut written: u32 = 0;
            let ok = unsafe {
                WriteFile(
                    self.handle,
                    buf.as_ptr(),
                    buf.len().min(u32::MAX as usize) as u32,
                    &mut written,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            Ok(written as usize)
        }

        fn flush(&mut self) -> io::Result<()> {
            let ok = unsafe { FlushFileBuffers(self.handle) };
            if ok == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }
    }

    /// Подключиться к pipe как клиент (используется для пробуждения сервера и в тестах).
    pub fn open_client(short_name: &str) -> io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(format!("{PIPE_PREFIX}{short_name}"))
    }

    #[allow(dead_code)]
    fn _assert_handle_traits(file: &std::fs::File) {
        let _ = file.as_raw_handle();
        let _: *mut c_void = ptr::null_mut();
    }
}

#[cfg(windows)]
use win::{PipeIo, PipeServer};

/// Разбудить серверный поток, ожидающий `ConnectNamedPipe` (для остановки).
#[cfg(windows)]
fn wake_pipe(short_name: &str) {
    let _ = win::open_client(short_name);
}

#[cfg(windows)]
fn start_pipe_worker<F>(short_name: &str, handler: F) -> Result<PipeWorker, String>
where
    F: Fn(PipeIo) + Send + Sync + 'static,
{
    // Проверяем, что экземпляр pipe можно создать (не занят другой службой).
    let first = PipeServer::create(short_name).map_err(|e| format!("pipe {short_name}: {e}"))?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    let name = short_name.to_string();
    let handler = Arc::new(handler);
    let handle = std::thread::spawn(move || {
        let mut next = Some(first);
        loop {
            let server = match next.take() {
                Some(s) => s,
                None => match PipeServer::create(&name) {
                    Ok(s) => s,
                    Err(_) => break,
                },
            };
            if stop_thread.load(Ordering::SeqCst) {
                break;
            }
            if server.connect().is_err() {
                if stop_thread.load(Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
                continue;
            }
            if stop_thread.load(Ordering::SeqCst) {
                break;
            }
            // Следующий экземпляр создаём заранее, чтобы клиенты не получали отказ.
            next = PipeServer::create(&name).ok();
            let io = PipeIo::new(server.handle);
            let handler_conn = handler.clone();
            std::thread::spawn(move || {
                handler_conn(io);
                // server закрывается здесь (DisconnectNamedPipe + CloseHandle).
                drop(server);
            });
        }
    });
    Ok(PipeWorker {
        name: short_name.to_string(),
        stop,
        handle: Some(handle),
    })
}

/// Статус агентов для UI.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentPipeStatus {
    pub running: bool,
    pub ssh_pipe: Option<String>,
    pub gpg_pipe: Option<String>,
}

impl AgentServer {
    pub fn status(&self) -> AgentPipeStatus {
        let (ssh, gpg) = self.pipe_names();
        AgentPipeStatus {
            running: ssh.is_some() || gpg.is_some(),
            ssh_pipe: ssh.map(|n| format!(r"\\.\pipe\{n}")),
            gpg_pipe: gpg.map(|n| format!(r"\\.\pipe\{n}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn ssh_pipe_serves_identities_frame() {
        use std::io::{Read, Write};
        let pipe_name = format!("vaultcore-test-ssh-{}", std::process::id());
        let provider: SshKeysProvider = Arc::new(|| {
            let pem = test_ed25519_openssh();
            vec![SshAgentKey::from_fields(&pem, None, "test-agent-key").unwrap()]
        });
        let worker = start_ssh_pipe(&pipe_name, provider).unwrap();
        // Даём серверному потоку создать экземпляр pipe и начать ожидание.
        std::thread::sleep(std::time::Duration::from_millis(150));
        let mut client = win::open_client(&pipe_name).unwrap();
        let req = [11u8];
        client.write_all(&(req.len() as u32).to_be_bytes()).unwrap();
        client.write_all(&req).unwrap();
        client.flush().unwrap();
        let mut len_buf = [0u8; 4];
        client.read_exact(&mut len_buf).unwrap();
        let mut resp = vec![0u8; u32::from_be_bytes(len_buf) as usize];
        client.read_exact(&mut resp).unwrap();
        assert_eq!(resp[0], 12, "SSH_AGENT_IDENTITIES_ANSWER");
        assert_eq!(&resp[1..5], &1u32.to_be_bytes());
        drop(client);
        drop(worker);
    }

    #[cfg(windows)]
    #[test]
    fn real_ssh_add_lists_keys_from_pipe() {
        use std::process::Command;
        // Системная служба ssh-agent занимает тот же pipe — тогда не вмешиваемся.
        let service_running = Command::new("sc")
            .args(["query", "ssh-agent"])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("RUNNING"))
            .unwrap_or(false);
        if service_running {
            return;
        }
        let ssh_add_available = Command::new("where")
            .arg("ssh-add")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !ssh_add_available {
            return;
        }
        let provider: SshKeysProvider = Arc::new(|| {
            let pem = test_ed25519_openssh();
            vec![SshAgentKey::from_fields(&pem, None, "vaultcore-ssh-add-test").unwrap()]
        });
        let Ok(worker) = start_ssh_pipe(SSH_PIPE_DEFAULT, provider) else {
            return;
        };
        std::thread::sleep(std::time::Duration::from_millis(250));
        let out = Command::new("ssh-add").arg("-L").output();
        drop(worker);
        let out = out.expect("запуск ssh-add");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "ssh-add -L завершился ошибкой: {stderr}"
        );
        assert!(
            stdout.contains("ssh-ed25519") && stdout.contains("vaultcore-ssh-add-test"),
            "ssh-add -L не увидел ключ агента: {stdout}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn gpg_pipe_answers_getinfo_version() {
        use std::io::{BufRead, BufReader, Write};
        let pipe_name = format!("vaultcore-test-gpg-{}", std::process::id());
        let provider: GpgKeysProvider = Arc::new(Vec::new);
        let worker = start_gpg_pipe(&pipe_name, provider).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(150));
        let client = win::open_client(&pipe_name).unwrap();
        {
            let mut writer = &client;
            writer.write_all(b"GETINFO version\nBYE\n").unwrap();
            writer.flush().unwrap();
        }
        let mut reader = BufReader::new(&client);
        let mut first = String::new();
        reader.read_line(&mut first).unwrap();
        assert_eq!(
            first.trim(),
            format!("D {}", core_rust::gpg_agent::GPG_AGENT_VERSION)
        );
        let mut second = String::new();
        reader.read_line(&mut second).unwrap();
        assert_eq!(second.trim(), "OK");
        drop(client);
        drop(worker);
    }

    #[cfg(windows)]
    fn test_ed25519_openssh() -> String {
        // Детерминированный тестовый Ed25519-ключ (только для unit-тестов).
        use ssh_key::private::{Ed25519Keypair, KeypairData};
        let seed = [7u8; 32];
        let dalek = ed25519_dalek::SigningKey::from_bytes(&seed);
        let kp = Ed25519Keypair::from(&dalek);
        let key = ssh_key::PrivateKey::new(KeypairData::Ed25519(kp), "test").unwrap();
        key.to_openssh(ssh_key::LineEnding::LF).unwrap().to_string()
    }
}
