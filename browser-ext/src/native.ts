import nacl from "tweetnacl";
import type { VcEntry, VcStatus } from "./protocol";

export const NATIVE_HOST = "com.thodstein.vaultcore.proxy";

function toB64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

function fromB64(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

interface Pending {
  resolve: (value: unknown) => void;
  reject: (reason: Error) => void;
}

/**
 * Мост к `vaultcore-proxy.exe` через Native Messaging.
 * Рукопожатие: обмен публичными ключами X25519 (plain-native сообщение),
 * далее все пакеты шифруются X25519 + XSalsa20-Poly1305 (nacl.box.before/after).
 */
export class NativeBridge {
  private port: chrome.runtime.Port | null = null;
  private keyPair = nacl.box.keyPair();
  private shared: Uint8Array | null = null;
  private pending = new Map<number, Pending>();
  private nextId = 1;
  private connecting: Promise<void> | null = null;

  async ensureConnected(): Promise<void> {
    if (this.port && this.shared) return;
    if (this.connecting) return this.connecting;
    this.connecting = new Promise<void>((resolve, reject) => {
      let port: chrome.runtime.Port;
      try {
        port = chrome.runtime.connectNative(NATIVE_HOST);
      } catch (e) {
        reject(new Error(`Не удалось подключиться к ${NATIVE_HOST}: ${String(e)}`));
        return;
      }
      this.port = port;
      this.keyPair = nacl.box.keyPair();
      this.shared = null;
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          try {
            port.disconnect();
          } catch {
            /* ignore */
          }
          reject(new Error("Таймаут рукопожатия с vaultcore-proxy (установлен ли native host?)"));
        }
      }, 4000);

      port.onMessage.addListener((msg: Record<string, unknown>) => {
        if (!this.shared) {
          if (typeof msg.public_key !== "string") {
            if (!settled) {
              settled = true;
              clearTimeout(timer);
              reject(new Error("Прокси не прислал публичный ключ"));
            }
            return;
          }
          this.shared = nacl.box.before(fromB64(msg.public_key), this.keyPair.secretKey);
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            resolve();
          }
          return;
        }
        try {
          const nonce = fromB64(String(msg.nonce ?? ""));
          const ciphertext = fromB64(String(msg.ciphertext ?? ""));
          const plain = nacl.box.open.after(ciphertext, nonce, this.shared);
          if (!plain) throw new Error("не удалось расшифровать ответ прокси");
          const decoded = JSON.parse(new TextDecoder().decode(plain)) as { id?: number } & Record<string, unknown>;
          const id = Number(decoded.id ?? 0);
          const p = this.pending.get(id);
          if (p) {
            this.pending.delete(id);
            p.resolve(decoded);
          }
        } catch (e) {
          for (const [, p] of this.pending) p.reject(new Error(String(e)));
          this.pending.clear();
        }
      });
      port.onDisconnect.addListener(() => {
        const lastError = chrome.runtime.lastError?.message;
        this.port = null;
        this.shared = null;
        for (const [, p] of this.pending) {
          p.reject(new Error(`Native host отключился${lastError ? `: ${lastError}` : ""}`));
        }
        this.pending.clear();
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(new Error(`Native host отключился до рукопожатия${lastError ? `: ${lastError}` : ""}`));
        }
      });
      port.postMessage({
        action: "handshake",
        version: 1,
        public_key: toB64(this.keyPair.publicKey),
      });
    });
    try {
      await this.connecting;
    } finally {
      this.connecting = null;
    }
  }

  async request<T>(action: string, payload: Record<string, unknown> = {}): Promise<T> {
    await this.ensureConnected();
    const port = this.port;
    const shared = this.shared;
    if (!port || !shared) throw new Error("Native host не подключён");
    const id = this.nextId++;
    const body = new TextEncoder().encode(JSON.stringify({ id, action, ...payload }));
    const nonce = nacl.randomBytes(nacl.box.nonceLength);
    const ciphertext = nacl.box.after(body, nonce, shared);
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.pending.delete(id)) reject(new Error("Таймаут ответа vaultcore-proxy"));
      }, 6000);
      this.pending.set(id, {
        resolve: (v) => {
          clearTimeout(timer);
          resolve(v as T);
        },
        reject: (e) => {
          clearTimeout(timer);
          reject(e);
        },
      });
      port.postMessage({ nonce: toB64(nonce), ciphertext: toB64(ciphertext) });
    });
  }

  async status(): Promise<VcStatus> {
    return this.request<VcStatus>("status");
  }

  async getEntries(domain: string): Promise<VcEntry[]> {
    const res = await this.request<{ entries?: VcEntry[] }>("get-entries", { domain });
    return Array.isArray(res.entries) ? res.entries : [];
  }

  async saveEntry(entry: { url: string; username: string; password: string }): Promise<{ saved: boolean }> {
    return this.request<{ saved: boolean }>("save-entry", entry);
  }
}
