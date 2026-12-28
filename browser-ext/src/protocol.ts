export interface VcEntry {
  uuid?: string;
  title: string;
  username: string;
  password: string;
  url: string;
  otp?: string;
  tags?: string[];
  fields?: Record<string, string>;
}

export interface VcStatus {
  associated: boolean;
  vault_open: boolean;
  entries: number;
  version: string;
}

export interface VcSaveCandidate {
  url: string;
  username: string;
  password: string;
}

const MULTI_SUFFIXES = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "ne.jp", "or.jp",
  "com.br", "com.cn", "co.in", "com.mx", "com.tr", "com.ua", "co.kr", "com.tw", "com.hk", "co.za",
  "com.sg", "co.nz", "com.ru", "github.io", "pages.dev", "vercel.app", "netlify.app", "herokuapp.com",
]);

/** Регистрируемый домен (eTLD+1) — используется для анти-фишинговой проверки. */
export function registrableDomain(input: string): string {
  let host = input.trim().toLowerCase();
  if (host.includes("://")) {
    try {
      host = new URL(host).hostname;
    } catch {
      return "";
    }
  }
  host = host.replace(/\.$/, "");
  if (!host || /^[0-9.]+$/.test(host) || host.includes(":")) return host;
  const parts = host.split(".").filter(Boolean);
  if (parts.length <= 2) return host;
  const last2 = parts.slice(-2).join(".");
  return MULTI_SUFFIXES.has(last2) ? parts.slice(-3).join(".") : last2;
}

/** Домен записи соответствует домену страницы (защита от фишинга и подмены поддомена). */
export function domainMatches(entryUrl: string, pageUrl: string): boolean {
  const a = registrableDomain(entryUrl);
  const b = registrableDomain(pageUrl);
  return a.length > 0 && a === b;
}

/** Обнаружение Punycode/омоглифов в хосте. */
export function isPunycodeHost(host: string): boolean {
  return host.toLowerCase().split(".").some((label) => label.startsWith("xn--"));
}

/**
 * WebAuthn rpId должен быть равен хосту страницы или быть его родительским
 * регистрируемым доменом (eTLD+1). Публичные суффиксы (co.uk, github.io) запрещены.
 */
export function rpIdMatchesHost(rpId: string, host: string): boolean {
  const r = rpId.trim().toLowerCase().replace(/\.$/, "");
  const h = host.trim().toLowerCase().replace(/\.$/, "");
  if (!r || !h || r.includes("/") || r.includes(":") || r.includes(" ")) return false;
  if (h === r) return true;
  if (!h.endsWith(`.${r}`)) return false;
  if (!r.includes(".")) return r === "localhost";
  return registrableDomain(`probe.${r}`) === r;
}
