import { NativeBridge } from "./native";
import { domainMatches, isPunycodeHost } from "./protocol";
import type { VcEntry } from "./protocol";

// Service worker MV3: единый мост к native proxy + проверка домена (анти-фишинг).
const bridge = new NativeBridge();

async function getLoginFor(url: string): Promise<{ entries: VcEntry[]; warning?: string }> {
  let host = "";
  try {
    host = new URL(url).hostname;
  } catch {
    return { entries: [] };
  }
  if (isPunycodeHost(host)) {
    return { entries: [], warning: `Punycode-домен (${host}): возможна омоглиф-атака. Автозаполнение заблокировано.` };
  }
  try {
    const entries = await bridge.getEntries(host);
    // Повторная проверка на стороне background: домен записи обязан совпадать с eTLD+1 страницы.
    const safe = entries.filter((e) => !e.url || domainMatches(e.url, url));
    return { entries: safe };
  } catch (e) {
    return { entries: [], warning: String(e) };
  }
}

chrome.runtime.onMessage.addListener((message: Record<string, unknown>, _sender, sendResponse) => {
  const type = String(message.type ?? "");
  if (type === "vc-get-login") {
    getLoginFor(String(message.url ?? ""))
      .then((res) => sendResponse({ ok: true, ...res }))
      .catch((e) => sendResponse({ ok: false, entries: [], warning: String(e) }));
    return true;
  }
  if (type === "vc-status") {
    bridge
      .status()
      .then((s) => sendResponse({ ok: true, status: s }))
      .catch((e) => sendResponse({ ok: false, error: String(e) }));
    return true;
  }
  if (type === "vc-save-entry") {
    const url = String(message.url ?? "");
    const username = String(message.username ?? "");
    const password = String(message.password ?? "");
    if (!url || !password) {
      sendResponse({ ok: false, error: "недостаточно данных для сохранения" });
      return false;
    }
    bridge
      .request("save-entry", { url, username, password })
      .then((res) => sendResponse({ ok: true, result: res }))
      .catch((e) => sendResponse({ ok: false, error: String(e) }));
    return true;
  }
  if (type === "vc-get-totp") {
    bridge
      .request<Record<string, unknown>>("get-totp", { domain: String(message.domain ?? "") })
      .then((res) => sendResponse({ ok: true, ...res }))
      .catch((e) => sendResponse({ ok: false, error: String(e) }));
    return true;
  }
  if (type === "vc-get-passkey") {
    // Passkeys (KPEX_PASSKEY_*): прокси возвращает метаданные credential без приватного ключа.
    bridge
      .request<Record<string, unknown>>("get-passkey", { domain: String(message.domain ?? "") })
      .then((res) => sendResponse({ ok: true, ...res }))
      .catch((e) => sendResponse({ ok: false, error: String(e) }));
    return true;
  }
  if (type === "vc-associate") {
    bridge
      .status()
      .then((s) => sendResponse({ ok: true, status: s }))
      .catch((e) => sendResponse({ ok: false, error: String(e) }));
    return true;
  }
  return false;
});

// При установке — приветственная страница-подсказка не открывается (приватность).
chrome.runtime.onInstalled.addListener(() => {
  void chrome.storage.local.set({ installed_at: Date.now() });
});
