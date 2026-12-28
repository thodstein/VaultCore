//! Транспорт 2 — Bluetooth RFCOMM/SPP на Windows (Win32 Winsock `AF_BTH`/`BTHPROTO_RFCOMM`).
//!
//! Реализовано без сторонних Bluetooth-стеков:
//! - сервер: `socket(AF_BTH, SOCK_STREAM, BTHPROTO_RFCOMM)` → `bind` → `getsockname`
//!   (получение RFCOMM-канала) → `listen` → `WSASetServiceW` (SDP-запись с UUID
//!   `a7e3c901-8b42-4d19-9f50-76a4b12e8c01`) → `accept` в цикле;
//! - поверх принятого потока выполняется E2E-рукопожатие и VCBT-сессия из
//!   `core_rust::sync_bt_session` (X25519 + XChaCha20-Poly1305, pinning `cert_sha256`);
//! - клиент: `connect` по MAC + UUID (Windows сам разрешает RFCOMM-канал через SDP).

use core_rust::sync_bt_frame::BtIdentity;
use core_rust::sync_http::VaultSyncStore;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

/// SPP UUID VaultCore (little-endian mixed для Win32 GUID).
pub const VAULTCORE_SPP_UUID_U128: u128 = 0xa7e3c901_8b42_4d19_9f50_76a4b12e8c01;
/// Классический SPP UUID 0x1101.
pub const SPP_UUID16: u16 = 0x1101;

fn sdp_header(type_code: u8, len: usize) -> Vec<u8> {
    if len <= 0xFF {
        vec![(type_code << 3) | 5, len as u8]
    } else if len <= 0xFFFF {
        let mut v = vec![(type_code << 3) | 6];
        v.extend_from_slice(&(len as u16).to_be_bytes());
        v
    } else {
        let mut v = vec![(type_code << 3) | 7];
        v.extend_from_slice(&(len as u32).to_be_bytes());
        v
    }
}

fn sdp_seq(inner: &[u8]) -> Vec<u8> {
    let mut v = sdp_header(6, inner.len());
    v.extend_from_slice(inner);
    v
}

fn sdp_u8(v: u8) -> Vec<u8> {
    vec![0x08, v]
}

fn sdp_u16(v: u16) -> Vec<u8> {
    let mut out = vec![0x09];
    out.extend_from_slice(&v.to_be_bytes());
    out
}

fn sdp_u32(v: u32) -> Vec<u8> {
    let mut out = vec![0x0A];
    out.extend_from_slice(&v.to_be_bytes());
    out
}

fn sdp_uuid16(v: u16) -> Vec<u8> {
    let mut out = vec![0x19];
    out.extend_from_slice(&v.to_be_bytes());
    out
}

fn sdp_uuid128(v: u128) -> Vec<u8> {
    let mut out = vec![0x1C];
    out.extend_from_slice(&v.to_be_bytes());
    out
}

fn sdp_text(s: &str) -> Vec<u8> {
    let mut out = sdp_header(4, s.len());
    out.extend_from_slice(s.as_bytes());
    out
}

fn sdp_attr(id: u16, value: &[u8]) -> Vec<u8> {
    let mut out = sdp_u16(id);
    out.extend_from_slice(value);
    out
}

/// Собрать SDP-запись RFCOMM-сервиса VaultCore (SDP binary format, big-endian).
/// Содержит ServiceClassIDList (SPP 0x1101 + VaultCore UUID128), ProtocolDescriptorList
/// (L2CAP PSM 3 + RFCOMM канал), BrowseGroupList, BluetoothProfileDescriptorList и ServiceName.
pub fn build_sdp_record(channel: u8, service_name: &str) -> Vec<u8> {
    let mut attrs = Vec::new();
    // ServiceRecordHandle = 0x00010000
    attrs.extend_from_slice(&sdp_attr(0x0000, &sdp_u32(0x0001_0000)));
    // ServiceClassIDList
    let mut classes = Vec::new();
    classes.extend_from_slice(&sdp_uuid16(SPP_UUID16));
    classes.extend_from_slice(&sdp_uuid128(VAULTCORE_SPP_UUID_U128));
    attrs.extend_from_slice(&sdp_attr(0x0001, &sdp_seq(&classes)));
    // ProtocolDescriptorList
    let mut l2cap = Vec::new();
    l2cap.extend_from_slice(&sdp_uuid16(0x0100));
    l2cap.extend_from_slice(&sdp_u16(0x0003));
    let mut rfcomm = Vec::new();
    rfcomm.extend_from_slice(&sdp_uuid16(0x0003));
    rfcomm.extend_from_slice(&sdp_u8(channel));
    let mut protocols = Vec::new();
    protocols.extend_from_slice(&sdp_seq(&l2cap));
    protocols.extend_from_slice(&sdp_seq(&rfcomm));
    attrs.extend_from_slice(&sdp_attr(0x0004, &sdp_seq(&protocols)));
    // BrowseGroupList (PublicBrowseRoot 0x1002)
    attrs.extend_from_slice(&sdp_attr(0x0005, &sdp_seq(&sdp_uuid16(0x1002))));
    // BluetoothProfileDescriptorList: SPP v1.2
    let mut profile = Vec::new();
    profile.extend_from_slice(&sdp_uuid16(SPP_UUID16));
    profile.extend_from_slice(&sdp_u16(0x0102));
    attrs.extend_from_slice(&sdp_attr(0x0009, &sdp_seq(&sdp_seq(&profile))));
    // ServiceName
    attrs.extend_from_slice(&sdp_attr(0x0100, &sdp_text(service_name)));
    sdp_seq(&attrs)
}

/// Размер заголовка `BTH_SET_SERVICE` до поля `pRecord` (packed(1), x86_64: 8+8+4+20+4 = 44).
pub const BTH_SET_SERVICE_HEADER: usize = 44;

/// Заполнить `BTH_SET_SERVICE` + SDP-запись в одном буфере (ptr-значения пишутся как native usize).
pub fn encode_bth_set_service(
    record: &[u8],
    sdp_version_ptr: usize,
    record_handle_ptr: usize,
) -> Vec<u8> {
    let mut blob = vec![0u8; BTH_SET_SERVICE_HEADER + record.len()];
    blob[0..8].copy_from_slice(&(sdp_version_ptr as u64).to_ne_bytes());
    blob[8..16].copy_from_slice(&(record_handle_ptr as u64).to_ne_bytes());
    blob[16..20].copy_from_slice(&0u32.to_ne_bytes()); // fCodService
    let rec_len = record.len() as u32;
    blob[40..44].copy_from_slice(&rec_len.to_ne_bytes());
    blob[BTH_SET_SERVICE_HEADER..].copy_from_slice(record);
    blob
}

/// Разобрать MAC-адрес Bluetooth `"AA:BB:CC:DD:EE:FF"` в 48-битный BTH_ADDR.
pub fn parse_bt_mac(mac: &str) -> Result<u64, String> {
    let clean: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if clean.len() != 12 {
        return Err(format!("некорректный Bluetooth MAC: {mac}"));
    }
    u64::from_str_radix(&clean, 16).map_err(|e| format!("Bluetooth MAC: {e}"))
}

/// Запущенный RFCOMM-сервер (останавливается при Drop).
pub struct BtRfcommServer {
    pub channel: u8,
    stop: Arc<AtomicBool>,
    #[cfg(windows)]
    socket: Arc<std::sync::Mutex<Option<usize>>>,
    handle: Option<JoinHandle<()>>,
}

impl Drop for BtRfcommServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        {
            if let Ok(mut g) = self.socket.lock() {
                if let Some(s) = g.take() {
                    // Закрываем слушающий сокет, чтобы разблокировать accept().
                    unsafe { win::close_socket(s) };
                }
            }
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Конфигурация RFCOMM-сервера.
#[derive(Debug, Clone)]
pub struct BtServerConfig {
    pub identity_secret_hex: String,
    pub expected_client_fp: String,
    pub store_root: PathBuf,
    pub media_base: PathBuf,
    pub service_name: String,
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::io::{Read, Write};
    use std::mem::size_of;
    use windows_sys::core::GUID;
    use windows_sys::Win32::Devices::Bluetooth::{AF_BTH, BTHPROTO_RFCOMM, NS_BTH, SOCKADDR_BTH};
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Networking::WinSock::{
        accept, bind, closesocket, connect, getsockname, listen, recv, send, socket,
        WSASetServiceW, WSAStartup, CSADDR_INFO, INVALID_SOCKET, RNRSERVICE_REGISTER, SOCKADDR,
        SOCKET, SOCKET_ADDRESS, SOCKET_ERROR, SOCK_STREAM, WSADATA, WSAQUERYSETW,
    };
    use windows_sys::Win32::System::Com::BLOB as CoBlob;

    pub unsafe fn close_socket(s: usize) {
        let _ = closesocket(s as SOCKET);
    }

    fn wsa_init() -> Result<(), String> {
        let mut data: WSADATA = unsafe { std::mem::zeroed() };
        // MAKEWORD(2, 2)
        let rc = unsafe { WSAStartup(0x0202, &mut data) };
        if rc != 0 {
            return Err(format!("WSAStartup: код {rc}"));
        }
        Ok(())
    }

    fn last_wsa_err() -> String {
        std::io::Error::last_os_error().to_string()
    }

    pub struct WinBtSocket {
        pub s: SOCKET,
    }

    impl Read for WinBtSocket {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let n = unsafe {
                recv(
                    self.s,
                    buf.as_mut_ptr(),
                    buf.len().min(i32::MAX as usize) as i32,
                    0,
                )
            };
            if n < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }
    }

    impl Write for WinBtSocket {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let n = unsafe {
                send(
                    self.s,
                    buf.as_ptr(),
                    buf.len().min(i32::MAX as usize) as i32,
                    0,
                )
            };
            if n < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Drop for WinBtSocket {
        fn drop(&mut self) {
            unsafe {
                close_socket(self.s);
            }
        }
    }

    fn parse_identity(secret_hex: &str) -> Result<BtIdentity, String> {
        let bytes = hex::decode(secret_hex.trim()).map_err(|e| e.to_string())?;
        if bytes.len() != 32 {
            return Err("приватный ключ BT должен быть 32 байта".into());
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(BtIdentity::from_secret_bytes(arr))
    }

    pub fn start_server(cfg: BtServerConfig) -> Result<BtRfcommServer, String> {
        wsa_init()?;
        let _ = parse_identity(&cfg.identity_secret_hex)?;
        let sock = unsafe { socket(AF_BTH as i32, SOCK_STREAM, BTHPROTO_RFCOMM as i32) };
        if sock == INVALID_SOCKET {
            return Err(format!("socket(AF_BTH): {}", last_wsa_err()));
        }
        let mut addr: SOCKADDR_BTH = unsafe { std::mem::zeroed() };
        addr.addressFamily = AF_BTH;
        addr.btAddr = 0;
        addr.port = 0; // любой свободный RFCOMM-канал
        let bind_rc = unsafe {
            bind(
                sock,
                &addr as *const SOCKADDR_BTH as *const SOCKADDR,
                size_of::<SOCKADDR_BTH>() as i32,
            )
        };
        if bind_rc == SOCKET_ERROR {
            let e = last_wsa_err();
            unsafe { close_socket(sock) };
            return Err(format!("bind(AF_BTH): {e}"));
        }
        let mut bound: SOCKADDR_BTH = unsafe { std::mem::zeroed() };
        let mut bound_len = size_of::<SOCKADDR_BTH>() as i32;
        let name_rc = unsafe {
            getsockname(
                sock,
                &mut bound as *mut SOCKADDR_BTH as *mut SOCKADDR,
                &mut bound_len,
            )
        };
        if name_rc == SOCKET_ERROR {
            let e = last_wsa_err();
            unsafe { close_socket(sock) };
            return Err(format!("getsockname(AF_BTH): {e}"));
        }
        let channel = bound.port as u8;
        if unsafe { listen(sock, 4) } == SOCKET_ERROR {
            let e = last_wsa_err();
            unsafe { close_socket(sock) };
            return Err(format!("listen(AF_BTH): {e}"));
        }

        // SDP-запись + WSASetServiceW (публикация сервиса по UUID VaultCore/SPP).
        let record = build_sdp_record(channel, &cfg.service_name);
        let mut sdp_version: u32 = 1;
        let mut record_handle: HANDLE = std::ptr::null_mut();
        let mut set_blob = encode_bth_set_service(
            &record,
            &mut sdp_version as *mut u32 as usize,
            &mut record_handle as *mut HANDLE as usize,
        );
        let mut com_blob = CoBlob {
            cbSize: set_blob.len() as u32,
            pBlobData: set_blob.as_mut_ptr(),
        };
        let mut cs_addr = CSADDR_INFO {
            LocalAddr: SOCKET_ADDRESS {
                lpSockaddr: &mut bound as *mut SOCKADDR_BTH as *mut SOCKADDR,
                iSockaddrLength: size_of::<SOCKADDR_BTH>() as i32,
            },
            RemoteAddr: SOCKET_ADDRESS {
                lpSockaddr: std::ptr::null_mut(),
                iSockaddrLength: 0,
            },
            iSocketType: SOCK_STREAM,
            iProtocol: BTHPROTO_RFCOMM as i32,
        };
        let mut name_w: Vec<u16> = cfg
            .service_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut spp_guid = GUID::from_u128(super::VAULTCORE_SPP_UUID_U128);
        let wsa = WSAQUERYSETW {
            dwSize: size_of::<WSAQUERYSETW>() as u32,
            lpszServiceInstanceName: name_w.as_mut_ptr(),
            lpServiceClassId: &mut spp_guid,
            lpVersion: std::ptr::null_mut(),
            lpszComment: std::ptr::null_mut(),
            dwNameSpace: NS_BTH,
            lpNSProviderId: std::ptr::null_mut(),
            lpszContext: std::ptr::null_mut(),
            dwNumberOfProtocols: 0,
            lpafpProtocols: std::ptr::null_mut(),
            lpszQueryString: std::ptr::null_mut(),
            dwNumberOfCsAddrs: 1,
            lpcsaBuffer: &mut cs_addr,
            dwOutputFlags: 0,
            lpBlob: &mut com_blob,
        };
        let reg_rc = unsafe { WSASetServiceW(&wsa, RNRSERVICE_REGISTER, 0) };
        if reg_rc == SOCKET_ERROR {
            let e = last_wsa_err();
            unsafe { close_socket(sock) };
            return Err(format!("WSASetServiceW(register): {e}"));
        }

        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let socket_shared = Arc::new(std::sync::Mutex::new(Some(sock)));
        let store_root = cfg.store_root.clone();
        let media_base = cfg.media_base.clone();
        let expected_fp = cfg.expected_client_fp.clone();
        let identity_secret = cfg.identity_secret_hex.clone();
        let socket_thread = socket_shared.clone();
        let handle = std::thread::spawn(move || {
            let store = VaultSyncStore::new(&store_root);
            while !stop_thread.load(Ordering::SeqCst) {
                let client = unsafe { accept(sock, std::ptr::null_mut(), std::ptr::null_mut()) };
                if client == INVALID_SOCKET {
                    if stop_thread.load(Ordering::SeqCst) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    continue;
                }
                let identity = match parse_identity(&identity_secret) {
                    Ok(i) => i,
                    Err(_) => {
                        unsafe { close_socket(client) };
                        continue;
                    }
                };
                let fp = expected_fp.clone();
                let store = store.clone();
                let media = media_base.clone();
                std::thread::spawn(move || {
                    let mut stream = WinBtSocket { s: client };
                    let _ = core_rust::sync_bt_session::run_bt_server_stream(
                        &mut stream,
                        identity,
                        &fp,
                        &store,
                        &media,
                    );
                });
            }
            drop(socket_thread);
        });

        Ok(BtRfcommServer {
            channel,
            stop,
            socket: socket_shared,
            handle: Some(handle),
        })
    }

    /// Подключиться к RFCOMM-серверу по MAC-адресу (SDP-разрешение по UUID VaultCore).
    pub fn connect_client(mac: &str) -> Result<WinBtSocket, String> {
        wsa_init()?;
        let bt_addr: u64 = super::parse_bt_mac(mac)?;
        let sock = unsafe { socket(AF_BTH as i32, SOCK_STREAM, BTHPROTO_RFCOMM as i32) };
        if sock == INVALID_SOCKET {
            return Err(format!("socket(AF_BTH): {}", last_wsa_err()));
        }
        let mut addr: SOCKADDR_BTH = unsafe { std::mem::zeroed() };
        addr.addressFamily = AF_BTH;
        addr.btAddr = bt_addr;
        addr.serviceClassId = GUID::from_u128(super::VAULTCORE_SPP_UUID_U128);
        addr.port = 0; // Windows разрешит канал через SDP по serviceClassId
        let rc = unsafe {
            connect(
                sock,
                &addr as *const SOCKADDR_BTH as *const SOCKADDR,
                size_of::<SOCKADDR_BTH>() as i32,
            )
        };
        if rc == SOCKET_ERROR {
            let e = last_wsa_err();
            unsafe { close_socket(sock) };
            return Err(format!("connect(AF_BTH {mac}): {e}"));
        }
        Ok(WinBtSocket { s: sock })
    }
}

#[cfg(not(windows))]
mod win {
    use super::*;

    pub fn start_server(_cfg: BtServerConfig) -> Result<BtRfcommServer, String> {
        Err("Bluetooth RFCOMM-сервер Windows доступен только на Windows".into())
    }
}

/// Запустить RFCOMM-сервер VaultCore (Windows: Winsock AF_BTH + SDP).
pub fn start_bt_rfcomm_server(cfg: BtServerConfig) -> Result<BtRfcommServer, String> {
    #[cfg(windows)]
    {
        win::start_server(cfg)
    }
    #[cfg(not(windows))]
    {
        let _ = cfg;
        Err("Bluetooth RFCOMM-сервер Windows доступен только на Windows".into())
    }
}

/// RFCOMM-клиент Windows (E2E-канал поверх `WinBtSocket`).
#[cfg(windows)]
pub struct BtRfcommClient {
    pub stream: win::WinBtSocket,
}

#[cfg(windows)]
impl BtRfcommClient {
    pub fn connect(mac: &str) -> Result<Self, String> {
        Ok(Self {
            stream: win::connect_client(mac)?,
        })
    }

    /// Выполнить E2E-рукопожатие и вернуть готовый клиент сессии.
    pub fn handshake(
        self,
        identity_secret_hex: &str,
        expected_peer_fp: &str,
    ) -> Result<core_rust::sync_bt_session::BtSyncClient<win::WinBtSocket>, String> {
        let bytes = hex::decode(identity_secret_hex.trim()).map_err(|e| e.to_string())?;
        if bytes.len() != 32 {
            return Err("приватный ключ BT должен быть 32 байта".into());
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        let identity = BtIdentity::from_secret_bytes(arr);
        core_rust::sync_bt_session::BtSyncClient::connect(self.stream, identity, expected_peer_fp)
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sdp_record_contains_uuid_channel_and_name() {
        let rec = build_sdp_record(7, "VaultCoreSync");
        // Внешний Data Element — SEQUENCE (тип 6: 0x35 при 8-битной длине / 0x36 при 16-битной).
        assert_eq!(rec[0] >> 3, 6);
        assert!(rec[0] == 0x35 || rec[0] == 0x36);
        assert!(rec.len() > 60 && rec.len() < 300);
        // UUID128 VaultCore в big-endian (0x1c + 16 байт).
        let mut uuid = vec![0x1C];
        uuid.extend_from_slice(&VAULTCORE_SPP_UUID_U128.to_be_bytes());
        assert!(rec.windows(uuid.len()).any(|w| w == uuid.as_slice()));
        // UUID16 SPP 0x1101.
        assert!(rec.windows(3).any(|w| w == [0x19, 0x11, 0x01]));
        // RFCOMM UUID16 0x0003 + канал 7 (0x08 0x07).
        assert!(rec.windows(5).any(|w| w == [0x19, 0x00, 0x03, 0x08, 0x07]));
        // L2CAP PSM 3 (UUID16 0x0100 + uint16 3).
        assert!(rec
            .windows(6)
            .any(|w| w == [0x19u8, 0x01, 0x00, 0x09, 0x00, 0x03]));
        // Имя сервиса.
        assert!(rec
            .windows("VaultCoreSync".len())
            .any(|w| w == b"VaultCoreSync"));
    }

    #[test]
    fn bt_set_service_layout_and_mac_parsing() {
        let rec = build_sdp_record(1, "VaultCoreSync");
        let blob = encode_bth_set_service(&rec, 0x1122334455667788, 0x99AABBCCDDEEFF00);
        assert_eq!(blob.len(), BTH_SET_SERVICE_HEADER + rec.len());
        assert_eq!(blob[0..8], 0x1122334455667788u64.to_ne_bytes());
        assert_eq!(blob[8..16], 0x99AABBCCDDEEFF00u64.to_ne_bytes());
        assert_eq!(
            u32::from_ne_bytes(blob[40..44].try_into().unwrap()),
            rec.len() as u32
        );
        assert_eq!(&blob[44..], rec.as_slice());
        assert_eq!(parse_bt_mac("AA:BB:CC:DD:EE:FF").unwrap(), 0xAABBCCDDEEFF);
        assert_eq!(parse_bt_mac("aa-bb-cc-dd-ee-ff").unwrap(), 0xAABBCCDDEEFF);
        assert!(parse_bt_mac("zz:bb").is_err());
    }
}
