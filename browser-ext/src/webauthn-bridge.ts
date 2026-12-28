import { isPunycodeHost, registrableDomain, rpIdMatchesHost } from "./protocol";

// Изолированный content script: принимает WebAuthn-запросы от MAIN-world скрипта,
// проверяет домен (анти-фишинг) и проксирует в background → vaultcore-proxy.

interface WebAuthnMessage {
  source?: string;
  type?: string;
  requestId?: string;
  payload?: Record<string, unknown>;
}

function respond(requestId: string, body: Record<string, unknown>): void {
  window.postMessage({ source: "vaultcore-webauthn-response", requestId, ...body }, location.origin);
}

window.addEventListener("message", (ev: MessageEvent) => {
  if (ev.source !== window) return;
  const msg = ev.data as WebAuthnMessage | null;
  if (!msg || msg.source !== "vaultcore-webauthn" || typeof msg.requestId !== "string") return;
  const requestId = msg.requestId;
  if (location.protocol !== "https:" && location.protocol !== "http:") {
    respond(requestId, { ok: false, code: "insecure_context", error: "WebAuthn доступен только на https/http" });
    return;
  }
  const host = location.hostname.toLowerCase();
  if (isPunycodeHost(host)) {
    respond(requestId, { ok: false, code: "punycode", error: "Punycode-домен: Passkeys отключены" });
    return;
  }
  if (msg.type === "capable") {
    chrome.runtime
      .sendMessage({ type: "vc-passkey-capable" })
      .then((res: { ok?: boolean; capable?: boolean }) => respond(requestId, { ok: true, result: !!res?.capable }))
      .catch((e: unknown) => respond(requestId, { ok: true, result: false, error: String(e) }));
    return;
  }
  if (msg.type !== "create" && msg.type !== "get") return;
  const payload = msg.payload ?? {};
  const rpId = String(payload.rp_id || host);
  if (!rpIdMatchesHost(rpId, host)) {
    respond(requestId, { ok: false, code: "rp_mismatch", error: "rp_id не соответствует домену страницы" });
    return;
  }
  const rpReg = registrableDomain(rpId);
  const hostReg = registrableDomain(host);
  if (!rpReg || !hostReg || rpReg !== hostReg) {
    respond(requestId, { ok: false, code: "rp_mismatch", error: "rp_id вне eTLD+1 страницы" });
    return;
  }
  if (msg.type === "create") {
    chrome.runtime
      .sendMessage({
        type: "vc-passkey-create",
        payload: { ...payload, rp_id: rpId, origin: location.origin },
      })
      .then((res: { ok?: boolean; passkey?: Record<string, unknown>; error?: string }) => {
        const pk = res?.passkey;
        if (res?.ok && pk && pk.ok === true) {
          respond(requestId, { ok: true, data: pk.credential });
        } else {
          respond(requestId, {
            ok: false,
            code: (pk?.code as string | undefined) ?? "error",
            error: (pk?.error as string | undefined) ?? res?.error ?? "passkey-create failed",
          });
        }
      })
      .catch((e: unknown) => respond(requestId, { ok: false, code: "error", error: String(e) }));
    return;
  }
  // get: перебираем allowCredentials (если сайт передал список).
  const rawIds = Array.isArray(payload.credential_ids) ? (payload.credential_ids as unknown[]) : [];
  const ids = rawIds.filter((x): x is string => typeof x === "string" && x.length > 0);
  const tries = ids.length > 0 ? ids : [""];
  void (async () => {
    for (const credentialId of tries) {
      try {
        const res = (await chrome.runtime.sendMessage({
          type: "vc-passkey-get",
          payload: { ...payload, rp_id: rpId, origin: location.origin, credential_id: credentialId },
        })) as { ok?: boolean; passkey?: Record<string, unknown>; error?: string };
        const pk = res?.passkey;
        if (res?.ok && pk && pk.ok === true) {
          respond(requestId, { ok: true, data: pk.assertion });
          return;
        }
        const code = (pk?.code as string | undefined) ?? "error";
        if (code !== "no_passkey") {
          respond(requestId, {
            ok: false,
            code,
            error: (pk?.error as string | undefined) ?? res?.error ?? "passkey-get failed",
          });
          return;
        }
      } catch (e) {
        respond(requestId, { ok: false, code: "error", error: String(e) });
        return;
      }
    }
    respond(requestId, { ok: false, code: "no_passkey", error: "passkey не найден для домена" });
  })();
});
