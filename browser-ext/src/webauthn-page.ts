// MAIN-world скрипт: перехват WebAuthn navigator.credentials.create/get и
// мост к VaultCore (passkeys хранятся в KDBX по стандарту KPEX_PASSKEY_*).
// При любой ошибке/недоступности прокси управление возвращается штатному WebAuthn.
export {};

declare global {
  interface Window {
    __vaultcoreWebauthnInstalled?: boolean;
  }
}

interface PendingCall {
  resolve: (value: unknown) => void;
  reject: (reason: Error) => void;
  timer: number;
}

function b64urlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function b64urlDecode(input: string): Uint8Array {
  const norm = input.replace(/-/g, "+").replace(/_/g, "/");
  const pad = norm.length % 4 === 0 ? "" : "=".repeat(4 - (norm.length % 4));
  const binary = atob(norm + pad);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function toB64url(buf: ArrayBuffer | ArrayBufferView | null | undefined): string {
  if (!buf) return "";
  const view = buf instanceof ArrayBuffer ? new Uint8Array(buf) : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  return b64urlEncode(view);
}

function toArrayBuffer(b64: string): ArrayBuffer {
  const bytes = b64urlDecode(b64);
  const out = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(out).set(bytes);
  return out;
}

function install(): void {
  if (window.__vaultcoreWebauthnInstalled) return;
  const credentials = navigator.credentials;
  if (!credentials || typeof credentials.create !== "function" || typeof credentials.get !== "function") return;
  window.__vaultcoreWebauthnInstalled = true;

  const pending = new Map<string, PendingCall>();
  let seq = 1;

  window.addEventListener("message", (ev: MessageEvent) => {
    if (ev.source !== window) return;
    const data = ev.data as Record<string, unknown> | null;
    if (!data || data.source !== "vaultcore-webauthn-response") return;
    const requestId = String(data.requestId ?? "");
    const p = pending.get(requestId);
    if (!p) return;
    pending.delete(requestId);
    clearTimeout(p.timer);
    p.resolve(data);
  });

  function ask(type: string, payload: Record<string, unknown> = {}, timeoutMs = 8000): Promise<Record<string, unknown>> {
    const requestId = `vc-${Date.now()}-${seq++}`;
    return new Promise((resolve, reject) => {
      const timer = window.setTimeout(() => {
        if (pending.delete(requestId)) reject(new Error("VaultCore WebAuthn bridge timeout"));
      }, timeoutMs);
      pending.set(requestId, { resolve: (v) => resolve(v as Record<string, unknown>), reject, timer });
      window.postMessage({ source: "vaultcore-webauthn", type, requestId, payload }, location.origin);
    });
  }

  let capablePromise: Promise<boolean> | null = null;
  function vaultcoreCapable(): Promise<boolean> {
    if (!capablePromise) {
      capablePromise = ask("capable", {}, 1500)
        .then((res) => res.ok === true && res.result === true)
        .catch(() => false);
      // Не кэшируем отрицательный результат навсегда: прокси мог запуститься позже.
      void capablePromise.then((v) => {
        if (!v) setTimeout(() => (capablePromise = null), 5000);
      });
    }
    return capablePromise;
  }

  function extractAuthData(attestationObject: ArrayBuffer): ArrayBuffer {
    // Минимальный CBOR-парсер map {"fmt","attStmt","authData"} для getAuthenticatorData().
    const bytes = new Uint8Array(attestationObject);
    let pos = 0;
    const readHead = (): { major: number; value: number } => {
      const b = bytes[pos++];
      const major = b >> 5;
      const add = b & 0x1f;
      if (add < 24) return { major, value: add };
      if (add === 24) return { major, value: bytes[pos++] };
      if (add === 25) {
        const v = (bytes[pos] << 8) | bytes[pos + 1];
        pos += 2;
        return { major, value: v };
      }
      const v = ((bytes[pos] << 24) | (bytes[pos + 1] << 16) | (bytes[pos + 2] << 8) | bytes[pos + 3]) >>> 0;
      pos += 4;
      return { major, value: v };
    };
    const skip = (): void => {
      const h = readHead();
      if (h.major === 2 || h.major === 3) pos += h.value;
      else if (h.major === 4) for (let i = 0; i < h.value; i++) skip();
      else if (h.major === 5) for (let i = 0; i < h.value; i++) { skip(); skip(); }
    };
    const mapHead = readHead();
    if (mapHead.major !== 5) throw new Error("bad attestation cbor");
    for (let i = 0; i < mapHead.value; i++) {
      const keyHead = readHead();
      if (keyHead.major !== 3) {
        skip();
        continue;
      }
      const key = new TextDecoder().decode(bytes.slice(pos, pos + keyHead.value));
      pos += keyHead.value;
      const valPos = pos;
      if (key === "authData") {
        const valHead = readHead();
        if (valHead.major !== 2) throw new Error("bad authData cbor");
        return attestationObject.slice(valPos + (pos - valPos), pos + valHead.value);
      }
      pos = valPos;
      skip();
    }
    return new ArrayBuffer(0);
  }

  function makeCredential(kind: "create" | "get", data: Record<string, unknown>): PublicKeyCredential {
    const rawIdB64 = String(data.rawId ?? data.id ?? "");
    const rawId = toArrayBuffer(rawIdB64);
    const cred = Object.create(PublicKeyCredential.prototype) as PublicKeyCredential & Record<string, unknown>;
    let response: Record<string, unknown>;
    if (kind === "create") {
      const attestationObject = toArrayBuffer(String(data.attestationObject ?? ""));
      response = {
        clientDataJSON: toArrayBuffer(String(data.clientDataJSON ?? "")),
        attestationObject,
        getTransports: () => ["internal"],
        getPublicKeyAlgorithm: () => -7,
        getAuthenticatorData: () => {
          try {
            return extractAuthData(attestationObject);
          } catch {
            return new ArrayBuffer(0);
          }
        },
        getPublicKey: () => null,
      };
    } else {
      response = {
        clientDataJSON: toArrayBuffer(String(data.clientDataJSON ?? "")),
        authenticatorData: toArrayBuffer(String(data.authenticatorData ?? "")),
        signature: toArrayBuffer(String(data.signature ?? "")),
        userHandle: data.userHandle ? toArrayBuffer(String(data.userHandle)) : null,
      };
    }
    Object.defineProperties(cred, {
      id: { value: rawIdB64, enumerable: true },
      rawId: { value: rawId, enumerable: true },
      type: { value: "public-key", enumerable: true },
      authenticatorAttachment: { value: String(data.authenticatorAttachment ?? "platform"), enumerable: true },
      response: { value: response, enumerable: true },
      getClientExtensionResults: { value: () => ({}), enumerable: false },
      toJSON: {
        value: () => ({
          id: rawIdB64,
          rawId: rawIdB64,
          type: "public-key",
          authenticatorAttachment: String(data.authenticatorAttachment ?? "platform"),
          clientExtensionResults: {},
          response:
            kind === "create"
              ? {
                  clientDataJSON: String(data.clientDataJSON ?? ""),
                  attestationObject: String(data.attestationObject ?? ""),
                  transports: ["internal"],
                }
              : {
                  clientDataJSON: String(data.clientDataJSON ?? ""),
                  authenticatorData: String(data.authenticatorData ?? ""),
                  signature: String(data.signature ?? ""),
                  userHandle: data.userHandle ?? null,
                },
        }),
        enumerable: false,
      },
    });
    return cred;
  }

  const originalCreate = credentials.create.bind(credentials);
  const originalGet = credentials.get.bind(credentials);

  credentials.create = (async (options?: CredentialCreationOptions) => {
    const pk = options?.publicKey;
    if (pk) {
      try {
        const res = await ask("create", {
          rp_id: pk.rp?.id || location.hostname,
          origin: location.origin,
          challenge: toB64url(pk.challenge),
          username: pk.user?.name ?? "",
          user_display_name: pk.user?.displayName ?? "",
          user_handle: toB64url(pk.user?.id),
        });
        if (res.ok === true && res.data) {
          return makeCredential("create", res.data as Record<string, unknown>);
        }
      } catch {
        /* fallback to native WebAuthn */
      }
    }
    return originalCreate(options);
  }) as typeof credentials.create;

  credentials.get = (async (options?: CredentialRequestOptions) => {
    const pk = options?.publicKey;
    if (pk && options?.mediation !== "conditional") {
      try {
        const allow = Array.isArray(pk.allowCredentials)
          ? pk.allowCredentials.map((c) => toB64url(c.id)).filter((s) => s.length > 0)
          : [];
        const res = await ask("get", {
          rp_id: pk.rpId || location.hostname,
          origin: location.origin,
          challenge: toB64url(pk.challenge),
          credential_ids: allow,
        });
        if (res.ok === true && res.data) {
          return makeCredential("get", res.data as Record<string, unknown>);
        }
      } catch {
        /* fallback to native WebAuthn */
      }
    }
    return originalGet(options);
  }) as typeof credentials.get;

  // Сайты часто проверяют наличие платформенного аутентификатора перед вызовом create/get.
  const pkGlobal = window.PublicKeyCredential as typeof PublicKeyCredential | undefined;
  if (pkGlobal && typeof pkGlobal.isUserVerifyingPlatformAuthenticatorAvailable === "function") {
    const origAvailable = pkGlobal.isUserVerifyingPlatformAuthenticatorAvailable.bind(pkGlobal);
    pkGlobal.isUserVerifyingPlatformAuthenticatorAvailable = async (): Promise<boolean> => {
      if (await origAvailable()) return true;
      return vaultcoreCapable();
    };
  }
}

install();
