import { isPunycodeHost, registrableDomain } from "./protocol";
import type { VcEntry, VcStatus } from "./protocol";

const statusEl = document.getElementById("status") as HTMLDivElement;
const listEl = document.getElementById("list") as HTMLDivElement;
const warnEl = document.getElementById("warn") as HTMLDivElement;

async function activeTab(): Promise<chrome.tabs.Tab | null> {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  return tabs[0] ?? null;
}

async function refresh(): Promise<void> {
  const tab = await activeTab();
  const url = tab?.url ?? "";
  let host = "";
  try {
    host = new URL(url).hostname;
  } catch {
    host = "";
  }
  if (host && isPunycodeHost(host)) {
    warnEl.textContent = `Punycode-домен ${host}: возможна омоглиф-атака, автозаполнение заблокировано.`;
  }
  try {
    const res = (await chrome.runtime.sendMessage({ type: "vc-status" })) as {
      ok?: boolean;
      status?: VcStatus;
      error?: string;
    };
    if (!res?.ok || !res.status) {
      statusEl.textContent = `Прокси недоступен: ${res?.error ?? "нет ответа"}. Запустите desktop-win и зарегистрируйте vaultcore-proxy.`;
      return;
    }
    const s = res.status;
    statusEl.textContent = `Прокси ${s.version} · хранилище ${s.vault_open ? "открыто" : "закрыто"} · записей: ${s.entries} · сопряжение: ${s.associated ? "да" : "нет"}`;
  } catch (e) {
    statusEl.textContent = `Ошибка: ${String(e)}`;
    return;
  }
  if (!/^https?:/.test(url)) {
    listEl.textContent = "Откройте сайт для автозаполнения.";
    return;
  }
  const res = (await chrome.runtime.sendMessage({ type: "vc-get-login", url })) as {
    ok?: boolean;
    entries?: VcEntry[];
    warning?: string;
  };
  if (res.warning) warnEl.textContent = res.warning;
  const entries = res.entries ?? [];
  listEl.innerHTML = "";
  if (entries.length === 0) {
    listEl.textContent = `Нет записей для ${registrableDomain(url) || host}.`;
    return;
  }
  const tabId = tab?.id;
  for (const entry of entries) {
    const div = document.createElement("div");
    div.className = "entry";
    const strong = document.createElement("strong");
    strong.textContent = entry.title;
    const user = document.createElement("div");
    user.textContent = entry.username || "(без логина)";
    const btn = document.createElement("button");
    btn.textContent = "Заполнить";
    btn.addEventListener("click", () => {
      if (typeof tabId === "number") void chrome.tabs.sendMessage(tabId, { type: "vc-fill", entry });
      window.close();
    });
    div.append(strong, user, btn);
    listEl.appendChild(div);
  }
}

document.getElementById("fill")?.addEventListener("click", async () => {
  const tab = await activeTab();
  const tabId = tab?.id;
  if (typeof tabId === "number") await chrome.tabs.sendMessage(tabId, { type: "vc-rescan" });
});

document.getElementById("associate")?.addEventListener("click", () => {
  void chrome.runtime
    .sendMessage({ type: "vc-associate" })
    .then((res: { ok?: boolean; status?: VcStatus; error?: string }) => {
      statusEl.textContent = res?.ok
        ? `Сопряжение установлено. Прокси ${res.status?.version}, записей: ${res.status?.entries}.`
        : `Ошибка сопряжения: ${res?.error}`;
    });
});

void refresh();
