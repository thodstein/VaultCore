import { isPunycodeHost, registrableDomain } from "./protocol";
import { isVisibleInput, pickNewPassword } from "./new_password";
import type { VcEntry } from "./protocol";

// Content script: обнаружение форм входа, автозаполнение (логин/пароль/TOTP),
// перехват отправки формы для предложения сохранить, предупреждение о Punycode.

const OVERLAY_ID = "vaultcore-overlay";

/** Внедрить MAIN-world перехватчик WebAuthn (Passkeys) в контекст страницы. */
function injectWebAuthnPageScript(): void {
  try {
    if (document.querySelector('script[data-vaultcore="webauthn"]')) return;
    const s = document.createElement("script");
    s.src = chrome.runtime.getURL("webauthn-page.js");
    s.async = false;
    s.dataset.vaultcore = "webauthn";
    (document.head || document.documentElement).appendChild(s);
    s.addEventListener("load", () => s.remove());
  } catch {
    /* страница может запретить инъекцию — тогда работает штатный WebAuthn */
  }
}
injectWebAuthnPageScript();

function visibleInputs(root: ParentNode = document): HTMLInputElement[] {
  return Array.from(root.querySelectorAll<HTMLInputElement>("input")).filter((i) => {
    const style = window.getComputedStyle(i);
    const rect = i.getBoundingClientRect();
    return (
      isVisibleInput({
        display: style.display,
        visibility: style.visibility,
        opacity: style.opacity,
        width: rect.width,
        height: rect.height,
      }) &&
      !i.disabled &&
      !i.readOnly
    );
  });
}

function passwordFields(): HTMLInputElement[] {
  return visibleInputs().filter((i) => i.type === "password");
}

function usernameFieldFor(pw: HTMLInputElement): HTMLInputElement | null {
  const form = pw.form ?? document;
  const inputs = visibleInputs(form);
  const idx = inputs.indexOf(pw);
  const autocompletes = ["username", "email", "tel", "text"];
  for (let i = idx - 1; i >= 0; i--) {
    const cand = inputs[i];
    const ac = (cand.autocomplete || "").toLowerCase();
    const name = `${cand.name} ${cand.id} ${cand.placeholder}`.toLowerCase();
    if (cand.type !== "password" && (autocompletes.includes(ac) || /user|login|email|phone|mail/.test(name))) {
      return cand;
    }
  }
  return null;
}

function totpFieldFor(root: ParentNode = document): HTMLInputElement | null {
  return (
    visibleInputs(root).find((i) => {
      const hay = `${i.name} ${i.id} ${i.autocomplete} ${i.placeholder}`.toLowerCase();
      return i.type !== "password" && /totp|otp|2fa|twofactor|one-time|authenticator|код/.test(hay);
    }) ?? null
  );
}

function setNativeValue(input: HTMLInputElement, value: string): void {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  if (setter) setter.call(input, value);
  else input.value = value;
  input.dispatchEvent(new Event("input", { bubbles: true }));
  input.dispatchEvent(new Event("change", { bubbles: true }));
}

function fillEntry(entry: VcEntry): boolean {
  const pw = passwordFields()[0];
  if (!pw) return false;
  const user = usernameFieldFor(pw);
  if (user) setNativeValue(user, entry.username);
  setNativeValue(pw, entry.password);
  if (entry.otp) {
    void chrome.runtime
      .sendMessage({ type: "vc-get-totp", domain: registrableDomain(location.href) })
      .then((res: { ok?: boolean; code?: string }) => {
        const totp = totpFieldFor(pw.form ?? document);
        if (res?.ok && res.code && totp) setNativeValue(totp, res.code);
      })
      .catch(() => undefined);
  }
  pw.dispatchEvent(new Event("change", { bubbles: true }));
  return true;
}

function showOverlay(count: number, entries: VcEntry[]): void {
  document.getElementById(OVERLAY_ID)?.remove();
  const box = document.createElement("div");
  box.id = OVERLAY_ID;
  box.style.cssText =
    "position:fixed;right:14px;bottom:14px;z-index:2147483647;background:#141820;color:#eef1f6;border:1px solid #4cc2ff;border-radius:10px;padding:8px 10px;font:13px 'Segoe UI',system-ui,sans-serif;box-shadow:0 8px 24px rgba(0,0,0,.45);max-width:320px";
  const title = document.createElement("div");
  title.textContent = `VaultCore: ${count} ${count === 1 ? "запись" : "записей"}`;
  title.style.cssText = "font-weight:600;margin-bottom:6px";
  box.appendChild(title);
  for (const entry of entries.slice(0, 4)) {
    const btn = document.createElement("button");
    btn.textContent = `${entry.title}${entry.username ? ` · ${entry.username}` : ""}`;
    btn.style.cssText =
      "display:block;width:100%;text-align:left;margin:3px 0;padding:5px 8px;border-radius:6px;border:none;background:#242c39;color:#eef1f6;cursor:pointer";
    btn.addEventListener("click", (ev) => {
      ev.preventDefault();
      fillEntry(entry);
    });
    box.appendChild(btn);
  }
  const close = document.createElement("button");
  close.textContent = "×";
  close.style.cssText = "position:absolute;top:4px;right:8px;background:transparent;border:none;color:#98a3b6;cursor:pointer;font-size:15px";
  close.addEventListener("click", () => box.remove());
  box.style.position = "fixed";
  box.appendChild(close);
  document.documentElement.appendChild(box);
}

function showWarning(text: string): void {
  const box = document.createElement("div");
  box.id = OVERLAY_ID;
  box.textContent = `⚠ VaultCore: ${text}`;
  box.style.cssText =
    "position:fixed;right:14px;bottom:14px;z-index:2147483647;background:#3a0d16;color:#ffd4da;border:1px solid #ff6b81;border-radius:10px;padding:9px 12px;font:13px 'Segoe UI',system-ui,sans-serif;max-width:340px";
  document.documentElement.appendChild(box);
}

async function refreshBadge(): Promise<void> {
  if (!/^https?:$/.test(location.protocol)) return;
  const host = location.hostname;
  if (isPunycodeHost(host)) {
    showWarning(`Punycode-домен ${host} — автозаполнение отключено (возможна омоглиф-атака).`);
    return;
  }
  try {
    const res = (await chrome.runtime.sendMessage({ type: "vc-get-login", url: location.href })) as {
      ok?: boolean;
      entries?: VcEntry[];
      warning?: string;
    };
    if (!res?.ok) return;
    const entries = res.entries ?? [];
    if (entries.length === 0) return;
    // Автозаполнение единственной записи, если поле пароля пустое (настраиваемо).
    const stored = (await chrome.storage.local.get("autofill_single")) as { autofill_single?: boolean };
    const pw = passwordFields()[0];
    if (stored.autofill_single !== false && entries.length === 1 && pw && pw.value === "") {
      fillEntry(entries[0]);
    }
    showOverlay(entries.length, entries);
  } catch {
    /* native host недоступен — тихо игнорируем */
  }
}

// Перехват отправки формы: предложение сохранить/обновить учётные данные.
document.addEventListener(
  "submit",
  (ev) => {
    const form = ev.target as HTMLFormElement | null;
    if (!form || !/^https?:$/.test(location.protocol)) return;
    const pws = visibleInputs(form).filter((i) => i.type === "password");
    if (pws.length === 0) return;
    const picked = pickNewPassword(
      pws.map((i) => ({ value: i.value, autocomplete: i.autocomplete })),
    );
    if (!picked || picked.length < 6) return;
    const pw = pws[0];
    const user = usernameFieldFor(pw);
    const username = user?.value ?? "";
    const password = picked;
    void chrome.runtime
      .sendMessage({ type: "vc-save-entry", url: location.origin, username, password })
      .then((res: { ok?: boolean }) => {
        if (res?.ok) {
          // ненавязчивое уведомление
          const note = document.createElement("div");
          note.textContent = "VaultCore: учётные данные отправлены в прокси для сохранения";
          note.style.cssText =
            "position:fixed;right:14px;bottom:14px;z-index:2147483647;background:#10291f;color:#c9f7e2;border:1px solid #4cc2ff;border-radius:8px;padding:7px 10px;font:12px 'Segoe UI',system-ui,sans-serif";
          document.documentElement.appendChild(note);
          setTimeout(() => note.remove(), 2500);
        }
      })
      .catch(() => undefined);
  },
  true,
);

chrome.runtime.onMessage.addListener((msg: Record<string, unknown>, _sender, sendResponse) => {
  if (msg.type === "vc-fill" && msg.entry) {
    sendResponse({ ok: fillEntry(msg.entry as VcEntry) });
    return false;
  }
  if (msg.type === "vc-rescan") {
    void refreshBadge();
    sendResponse({ ok: true });
    return false;
  }
  return false;
});

void refreshBadge();
