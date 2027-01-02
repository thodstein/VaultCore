import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { check as checkUpdate } from "@tauri-apps/plugin-updater";
import { relaunch } from "@tauri-apps/plugin-process";
import QRCode from "qrcode";
import { api } from "./api";
import type {
  AttachmentInfo,
  AuditReport,
  BtServerInfo,
  EntryPayload,
  EntryTemplate,
  EntryView,
  GroupView,
  ImportSummary,
  IrohNodeInfo,
  MediaItem,
  OcrCandidate,
  PairingInfo,
  PeerRegistryView,
  ScreenCapture,
  Section,
  StorageStats,
  SyncServerInfo,
  Theme,
  TransportDecision,
  VaultInfo,
} from "./types";

const KDBX_SIZE_WARNING_BYTES = 25 * 1024 * 1024;

const EMPTY_PAYLOAD: EntryPayload = {
  title: "",
  username: "",
  password: "",
  url: "",
  notes: "",
  otp: "",
  entry_type: "login",
  group_path: [],
  tags: [],
  favorite: false,
  extra: {},
};

const TYPE_LABELS: Record<string, string> = {
  login: "Логин",
  card: "Карта",
  document: "Документ РФ",
  wifi: "Wi-Fi",
  ssh_key: "SSH/GPG ключ",
  note: "Заметка",
  passkey: "Passkey",
  media_vault_config: "Служебная",
};

const EXTRA_FIELD_HINTS: Record<string, { key: string; label: string }[]> = {
  card: [
    { key: "VaultCore.Card.Number", label: "Номер карты" },
    { key: "VaultCore.Card.Holder", label: "Держатель" },
    { key: "VaultCore.Card.ExpMonth", label: "Месяц (01–12)" },
    { key: "VaultCore.Card.ExpYear", label: "Год (YYYY)" },
    { key: "VaultCore.Card.CVV", label: "CVV" },
    { key: "VaultCore.Card.PIN", label: "PIN" },
    { key: "VaultCore.Card.Bank", label: "Банк" },
  ],
  document: [
    { key: "VaultCore.Doc.SubType", label: "Подтип (passport_rf, snils, inn, driver_license…)" },
    { key: "VaultCore.Doc.Series", label: "Серия" },
    { key: "VaultCore.Doc.Number", label: "Номер" },
    { key: "VaultCore.Doc.IssueDate", label: "Дата выдачи (YYYY-MM-DD)" },
    { key: "VaultCore.Doc.IssuerCode", label: "Код подразделения" },
    { key: "VaultCore.Doc.IssuerName", label: "Кем выдан" },
    { key: "VaultCore.Doc.FullName", label: "ФИО" },
  ],
  wifi: [
    { key: "VaultCore.Wifi.SSID", label: "SSID" },
    { key: "VaultCore.Wifi.AuthType", label: "Тип защиты (WPA/WPA2/WPA3/WEP)" },
  ],
  note: [{ key: "VaultCore.Note.SubType", label: "Подтип (markdown, recovery_codes, seed_phrase)" }],
};

function passwordStrengthColor(pw: string): string {
  if (!pw) return "transparent";
  let classes = 0;
  if (/[a-z]/.test(pw)) classes++;
  if (/[A-Z]/.test(pw)) classes++;
  if (/\d/.test(pw)) classes++;
  if (/[^A-Za-z0-9]/.test(pw)) classes++;
  const score = Math.min(1, pw.length / 20) * 0.5 + (classes / 4) * 0.5;
  const hue = Math.round(score * 130); // 0 (красный) → 130 (зелёный)
  return `hsl(${hue} 85% 48%)`;
}

function entrySubtitle(e: EntryView): string {
  switch (e.entry_type) {
    case "card": {
      const num = e.fields["VaultCore.Card.Number"] ?? "";
      return num ? `•••• ${num.slice(-4)}` : "Банковская карта";
    }
    case "wifi":
      return e.fields["VaultCore.Wifi.SSID"] ?? e.username;
    case "document":
      return [e.fields["VaultCore.Doc.SubType"], e.fields["VaultCore.Doc.Series"], e.fields["VaultCore.Doc.Number"]]
        .filter(Boolean)
        .join(" ");
    default:
      return e.username || e.url;
  }
}

function payloadFromEntry(e: EntryView): EntryPayload {
  const standard = new Set(["Title", "UserName", "Password", "URL", "Notes", "otp", "VaultCore.Type", "VaultCore.Pinned"]);
  const extra: Record<string, string> = {};
  Object.keys(e.fields).forEach((k) => {
    if (!standard.has(k)) extra[k] = e.fields[k];
  });
  return {
    title: e.title,
    username: e.username,
    password: e.password,
    url: e.url,
    notes: e.notes,
    otp: e.otp,
    entry_type: e.entry_type || "login",
    group_path: e.group_path ? e.group_path.split("/").filter(Boolean) : [],
    tags: e.tags,
    favorite: e.favorite,
    extra,
  };
}

export default function App() {
  const [theme, setTheme] = useState<Theme>(() => (localStorage.getItem("vc.theme") as Theme) || "dark");
  const [locked, setLocked] = useState(true);
  const [vaultPath, setVaultPath] = useState(() => localStorage.getItem("vc.path") || "vault.kdbx");
  const [savedVaults, setSavedVaults] = useState<string[]>(() => {
    try {
      const list = JSON.parse(localStorage.getItem("vc.vaults") || "[]") as string[];
      return Array.isArray(list) ? list.filter((x) => typeof x === "string" && x.trim()) : [];
    } catch {
      return [];
    }
  });
  const [faviconsEnabled, setFaviconsEnabled] = useState(() => localStorage.getItem("vc.favicons") !== "0");
  const [favicons, setFavicons] = useState<Record<string, string>>({});
  const faviconRequested = useRef<Set<string>>(new Set());
  const [password, setPassword] = useState("");
  const [info, setInfo] = useState<VaultInfo | null>(null);
  const [entries, setEntries] = useState<EntryView[]>([]);
  const [groups, setGroups] = useState<GroupView[]>([]);
  const [query, setQuery] = useState("");
  const [section, setSection] = useState<Section>("all");
  const [selectedUuid, setSelectedUuid] = useState<string | null>(null);
  const [editing, setEditing] = useState<{ uuid: string | null; payload: EntryPayload } | null>(null);
  const [largeType, setLargeType] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [quickAvailable, setQuickAvailable] = useState(false);
  const [autoLockMinutes, setAutoLockMinutes] = useState(() => Number(localStorage.getItem("vc.autolock") || "5"));
  const [clipboardSeconds, setClipboardSeconds] = useState(() => Number(localStorage.getItem("vc.clipboard") || "20"));
  const [lockPaused, setLockPaused] = useState(false);
  const [recent, setRecent] = useState<string[]>(() => JSON.parse(localStorage.getItem("vc.recent") || "[]") as string[]);
  const [folderFilter, setFolderFilter] = useState<string>("");
  const [totp, setTotp] = useState<{ code: string; remaining: number } | null>(null);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const lastActivity = useRef(Date.now());
  const searchRef = useRef<HTMLInputElement>(null);
  const failedUnlockRef = useRef(0);
  const [unlockLockedUntil, setUnlockLockedUntil] = useState(0);
  const [lockoutTick, setLockoutTick] = useState(0);

  const notify = useCallback((msg: string) => {
    setToast(msg);
    window.setTimeout(() => setToast(null), 2500);
  }, []);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("vc.theme", theme);
  }, [theme]);

  useEffect(() => {
    api.quickUnlockAvailable().then(setQuickAvailable).catch(() => setQuickAvailable(false));
  }, []);

  // Глобальный быстрый поиск Ctrl+Shift+Space (плагин шлёт событие в окно).
  useEffect(() => {
    let dispose: (() => void) | undefined;
    listen("vaultcore://quick-search", () => {
      setSection("all");
      window.setTimeout(() => {
        searchRef.current?.focus();
        searchRef.current?.select();
      }, 60);
    })
      .then((un) => {
        dispose = un;
      })
      .catch(() => undefined);
    return () => dispose?.();
  }, []);

  const lock = useCallback(async () => {
    try {
      await api.vaultLock();
    } catch {
      /* уже заблокировано */
    }
    setLocked(true);
    setEntries([]);
    setGroups([]);
    setSelectedUuid(null);
    setEditing(null);
    setLargeType(null);
    setTotp(null);
    setPassword("");
    setSelectedIds(new Set());
  }, []);

  // Умная автоблокировка: пауза при просмотре видео/импорте/синке/copy, иначе по таймауту.
  useEffect(() => {
    if (locked) return;
    const touch = () => {
      lastActivity.current = Date.now();
    };
    ["mousedown", "keydown", "touchstart", "wheel"].forEach((ev) => window.addEventListener(ev, touch));
    const timer = window.setInterval(() => {
      if (lockPaused) return;
      if (Date.now() - lastActivity.current > autoLockMinutes * 60_000) {
        void lock();
      }
    }, 5000);
    return () => {
      ["mousedown", "keydown", "touchstart", "wheel"].forEach((ev) => window.removeEventListener(ev, touch));
      window.clearInterval(timer);
    };
  }, [locked, autoLockMinutes, lockPaused, lock]);

  const refresh = useCallback(async () => {
    const [e, g, i] = await Promise.all([api.listEntries(), api.listGroups(), api.vaultInfo()]);
    setEntries(e);
    setGroups(g);
    setInfo(i);
  }, []);

  const rememberVaultPath = useCallback((p: string) => {
    const clean = p.trim();
    if (!clean) return;
    setSavedVaults((prev) => {
      const next = prev.includes(clean) ? prev : [clean, ...prev].slice(0, 20);
      localStorage.setItem("vc.vaults", JSON.stringify(next));
      return next;
    });
  }, []);

  // Favicons (прямой запрос к сайту из записи, локальный кэш в памяти).
  useEffect(() => {
    if (locked || !faviconsEnabled) return;
    let disposed = false;
    const hosts = new Map<string, string>();
    for (const e of entries) {
      if (!e.url || hosts.size >= 32) continue;
      try {
        const u = new URL(e.url);
        if (u.protocol !== "http:" && u.protocol !== "https:") continue;
        if (!hosts.has(u.hostname)) hosts.set(u.hostname, e.url);
      } catch {
        /* не URL */
      }
    }
    void (async () => {
      for (const [host, url] of hosts) {
        if (disposed) return;
        if (faviconRequested.current.has(host)) continue;
        faviconRequested.current.add(host);
        const data = await api.fetchFavicon(url).catch(() => null);
        if (disposed) return;
        setFavicons((prev) => ({ ...prev, [host]: data || "" }));
      }
    })();
    return () => {
      disposed = true;
    };
  }, [entries, locked, faviconsEnabled]);

  const afterUnlock = useCallback(
    async (p: string, pw: string) => {
      setInfo(await api.vaultOpen(p, pw));
      localStorage.setItem("vc.path", p);
      rememberVaultPath(p);
      setLocked(false);
      setPassword("");
      try {
        await api.secureWindow();
      } catch {
        /* не критично */
      }
      await refresh();
      notify("Хранилище открыто");
    },
    [notify, refresh, rememberVaultPath],
  );

  const handleOpen = async () => {
    setError(null);
    const now = Date.now();
    if (now < unlockLockedUntil) {
      setError(`Слишком много неверных попыток. Подождите ${Math.ceil((unlockLockedUntil - now) / 1000)} с.`);
      return;
    }
    setBusy(true);
    try {
      await afterUnlock(vaultPath, password);
      failedUnlockRef.current = 0;
      setUnlockLockedUntil(0);
    } catch (e) {
      failedUnlockRef.current += 1;
      if (failedUnlockRef.current >= 5) {
        const waitMs = Math.min(300_000, 15_000 * 2 ** Math.min(failedUnlockRef.current - 5, 4));
        setUnlockLockedUntil(Date.now() + waitMs);
        setError(`Слишком много неверных попыток. Вход заблокирован на ${Math.round(waitMs / 1000)} с (Brute-Force Throttling).`);
      } else {
        setError(String(e));
      }
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    if (unlockLockedUntil <= Date.now()) return;
    const t = window.setInterval(() => setLockoutTick((n) => n + 1), 1000);
    return () => window.clearInterval(t);
  }, [unlockLockedUntil, lockoutTick]);

  const handleCreate = async () => {
    setError(null);
    if (password.length < 8) {
      setError("Мастер-пароль минимум 8 символов");
      return;
    }
    setBusy(true);
    try {
      await api.vaultCreate(vaultPath, password);
      await afterUnlock(vaultPath, password);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleQuickUnlock = async () => {
    setError(null);
    setBusy(true);
    try {
      setInfo(await api.quickUnlock(vaultPath));
      rememberVaultPath(vaultPath);
      setLocked(false);
      await refresh();
      notify("Быстрая разблокировка выполнена");
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const enableQuickUnlock = async () => {
    if (!password) {
      notify("Введите мастер-пароль в поле разблокировки, чтобы включить Quick Unlock");
      await lock();
      return;
    }
    try {
      await api.quickUnlockEnable(password);
      localStorage.setItem("vc.path", vaultPath);
      setQuickAvailable(true);
      notify("Quick Unlock (DPAPI + Windows Hello) включён");
    } catch (e) {
      setError(String(e));
    }
  };

  const copyValue = async (label: string, value: string) => {
    if (!value) return;
    try {
      const msg = await api.copySensitive(value, clipboardSeconds);
      notify(`${label} скопировано: ${msg}`);
    } catch (e) {
      try {
        await navigator.clipboard.writeText(value);
        notify(`${label} скопировано (очистка через ${clipboardSeconds} с недоступна)`);
      } catch {
        notify(String(e));
      }
    }
    setLockPaused(true);
    window.setTimeout(() => setLockPaused(false), clipboardSeconds * 1000 + 500);
  };

  const openEntry = (uuid: string) => {
    setSelectedUuid(uuid);
    setRecent((prev) => {
      const next = [uuid, ...prev.filter((x) => x !== uuid)].slice(0, 8);
      localStorage.setItem("vc.recent", JSON.stringify(next));
      return next;
    });
  };

  const saveEntry = async () => {
    if (!editing) return;
    setBusy(true);
    setError(null);
    try {
      const saved = editing.uuid
        ? await api.updateEntry(editing.uuid, editing.payload)
        : await api.createEntry(editing.payload);
      setEditing(null);
      await refresh();
      openEntry(saved.uuid);
      notify("Запись сохранена");
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const removeEntry = async (uuid: string) => {
    if (!window.confirm("Удалить запись? UUID попадёт в <DeletedObjects> и запись не воскреснет при синхронизации.")) return;
    try {
      await api.deleteEntry(uuid);
      if (selectedUuid === uuid) setSelectedUuid(null);
      await refresh();
      notify("Запись удалена");
    } catch (e) {
      setError(String(e));
    }
  };

  const selected = useMemo(() => entries.find((e) => e.uuid === selectedUuid) ?? null, [entries, selectedUuid]);

  const visibleEntries = useMemo(() => {
    let list = entries;
    if (section === "favorites") list = list.filter((e) => e.favorite);
    if (section === "recent") list = list.filter((e) => recent.includes(e.uuid));
    if (folderFilter) list = list.filter((e) => e.group_path === folderFilter || e.group_path.startsWith(folderFilter + "/"));
    if (query.trim()) {
      const q = query.trim().toLowerCase();
      list = list.filter((e) =>
        [e.title, e.username, e.url, e.notes, e.group_path, ...e.tags].some((v) => v.toLowerCase().includes(q)),
      );
    }
    return list;
  }, [entries, section, recent, folderFilter, query]);

  const refreshTotp = useCallback(async (uri: string) => {
    if (!uri) {
      setTotp(null);
      return;
    }
    try {
      const res = await api.totpCode(uri, Math.floor(Date.now() / 1000));
      setTotp(res);
    } catch {
      setTotp(null);
    }
  }, []);

  useEffect(() => {
    if (!selected?.otp) {
      setTotp(null);
      return;
    }
    void refreshTotp(selected.otp);
    const t = window.setInterval(() => void refreshTotp(selected.otp), 1000);
    return () => window.clearInterval(t);
  }, [selected?.otp, refreshTotp]);

  const toggleFavorite = async (e: EntryView) => {
    const p = payloadFromEntry(e);
    p.favorite = !p.favorite;
    await api.updateEntry(e.uuid, p);
    await refresh();
  };

  const toggleSelect = (uuid: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(uuid)) next.delete(uuid);
      else next.add(uuid);
      return next;
    });
  };

  const bulkDelete = async () => {
    if (selectedIds.size === 0) return;
    if (!window.confirm(`Удалить выбранные записи (${selectedIds.size})?`)) return;
    for (const id of selectedIds) {
      await api.deleteEntry(id);
    }
    setSelectedIds(new Set());
    await refresh();
  };

  const openCreate = () => setEditing({ uuid: null, payload: { ...EMPTY_PAYLOAD, group_path: folderFilter ? folderFilter.split("/") : [] } });

  if (locked) {
    return (
      <div className="lock-screen">
        <div className="lock-card">
          <div className="brand">
            <span className="brand-mark">VC</span>
            <div>
              <h1>VaultCore</h1>
              <p>Локальный менеджер паролей · KDBX 4.1 · Zero-Knowledge</p>
            </div>
          </div>
          {savedVaults.length > 0 && (
            <div className="row gap wrap" aria-label="Сохранённые хранилища (Multi-Vault)">
              {savedVaults.map((p) => (
                <button
                  key={p}
                  type="button"
                  className={vaultPath === p ? "chip active" : "chip"}
                  title={p}
                  onClick={() => setVaultPath(p)}
                >
                  {p.split(/[\\/]/).pop()}
                </button>
              ))}
            </div>
          )}
          <label>
            Файл базы
            <input value={vaultPath} onChange={(e) => setVaultPath(e.target.value)} placeholder="C:\VaultCore\vault.kdbx" />
          </label>
          <label>
            Мастер-пароль
            <input
              type="password"
              value={password}
              autoFocus
              onChange={(e) => setPassword(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void handleOpen();
              }}
              placeholder="••••••••••••"
            />
          </label>
          {error && <div className="error">{error}</div>}
          <div className="row gap">
            <button className="primary" disabled={busy || !password || Date.now() < unlockLockedUntil} onClick={() => void handleOpen()}>
              {Date.now() < unlockLockedUntil ? `Подождите ${Math.ceil((unlockLockedUntil - Date.now()) / 1000)} с` : "Открыть"}
            </button>
            <button disabled={busy || !password} onClick={() => void handleCreate()}>
              Создать новую базу
            </button>
            {quickAvailable && (
              <button disabled={busy} onClick={() => void handleQuickUnlock()} title="Windows Hello / DPAPI">
                Быстрый вход
              </button>
            )}
          </div>
          <div className="theme-switch">
            {(["light", "dark", "amoled"] as Theme[]).map((t) => (
              <button key={t} className={theme === t ? "chip active" : "chip"} onClick={() => setTheme(t)}>
                {t === "light" ? "Светлая" : t === "dark" ? "Тёмная" : "AMOLED"}
              </button>
            ))}
          </div>
          {!api.isTauri && <div className="hint">Интерфейс открыт вне Tauri — команды хранилища недоступны до запуска `pnpm tauri dev`.</div>}
        </div>
      </div>
    );
  }

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand small">
          <span className="brand-mark">VC</span>
          <strong>VaultCore</strong>
          {info && (
            <span className="pill">
              {info.cipher} · {info.kdf} · {info.entry_count} записей
            </span>
          )}
        </div>
        <div className="search-wrap">
          <input
            ref={searchRef}
            className="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Поиск: название, логин, домен… (Ctrl+Shift+Space — из любого окна)"
          />
        </div>
        <div className="row gap">
          {lockPaused && <span className="pill warn">Автоблокировка на паузе</span>}
          <button onClick={openCreate}>+ Запись</button>
          <button onClick={() => void lock()} className="danger">
            Заблокировать
          </button>
        </div>
      </header>

      {info && info.size_bytes > KDBX_SIZE_WARNING_BYTES && (
        <div className="banner warn">
          База занимает {(info.size_bytes / 1024 / 1024).toFixed(1)} МБ (&gt; 25 МБ): тяжёлые фото и видео храните в Медиа-сейфе, а не во вложениях KDBX.
        </div>
      )}

      <div className="layout">
        <nav className="sidebar">
          {(
            [
              ["all", "Все записи"],
              ["favorites", "Избранное"],
              ["recent", "Недавние"],
            ] as [Section, string][]
          ).map(([id, label]) => (
            <button key={id} className={section === id ? "nav active" : "nav"} onClick={() => setSection(id)}>
              {label}
            </button>
          ))}
          <div className="nav-title">Папки</div>
          <button className={folderFilter === "" ? "nav active" : "nav"} onClick={() => setFolderFilter("")}>
            Все папки
          </button>
          {groups
            .filter((g) => g.path)
            .map((g) => (
              <button
                key={g.uuid}
                className={folderFilter === g.path ? "nav active" : "nav"}
                onClick={() => {
                  setSection("all");
                  setFolderFilter(g.path);
                }}
              >
                📁 {g.path}
              </button>
            ))}
          <div className="nav-title">Инструменты</div>
          {(
            [
              ["media", "Медиа-сейф"],
              ["devices", "Устройства и синхронизация"],
              ["ocr", "Офлайн-OCR"],
              ["import", "Импорт паролей"],
              ["audit", "Аудит безопасности"],
              ["generator", "Генератор"],
              ["settings", "Настройки"],
            ] as [Section, string][]
          ).map(([id, label]) => (
            <button key={id} className={section === id ? "nav active" : "nav"} onClick={() => setSection(id)}>
              {label}
            </button>
          ))}
        </nav>

        {section === "all" || section === "favorites" || section === "recent" ? (
          <>
            <section className="list">
              <div className="list-head">
                <span>{visibleEntries.length} записей</span>
                {selectedIds.size > 0 && (
                  <button className="small danger" onClick={() => void bulkDelete()}>
                    Удалить ({selectedIds.size})
                  </button>
                )}
              </div>
              {visibleEntries.map((e) => (
                <div
                  key={e.uuid}
                  className={selectedUuid === e.uuid ? "entry-card selected" : "entry-card"}
                  onClick={() => openEntry(e.uuid)}
                >
                  <input
                    type="checkbox"
                    checked={selectedIds.has(e.uuid)}
                    onClick={(ev) => ev.stopPropagation()}
                    onChange={() => toggleSelect(e.uuid)}
                    aria-label="Выбрать запись"
                  />
                  <span className="entry-icon">
                    {(() => {
                      let host = "";
                      try {
                        host = new URL(e.url).hostname;
                      } catch {
                        host = "";
                      }
                      const fav = host ? favicons[host] : "";
                      if (fav) return <img src={fav} alt="" width={20} height={20} style={{ borderRadius: 4 }} />;
                      return e.favorite ? "★" : e.entry_type === "card" ? "▭" : e.entry_type === "wifi" ? "≈" : e.entry_type === "note" ? "✎" : "●";
                    })()}
                  </span>
                  <div className="entry-main">
                    <div className="entry-title">{e.title || "(без названия)"}</div>
                    <div className="entry-sub">{entrySubtitle(e)}</div>
                  </div>
                  <span className="entry-type">{TYPE_LABELS[e.entry_type] ?? e.entry_type}</span>
                </div>
              ))}
              {visibleEntries.length === 0 && <div className="empty">Нет записей. Нажмите «+ Запись», чтобы создать первую.</div>}
            </section>
            <section className="detail">
              {selected ? (
                <EntryDetail
                  entry={selected}
                  totp={totp}
                  notify={notify}
                  onCopy={copyValue}
                  onLargeType={setLargeType}
                  onToggleFavorite={() => void toggleFavorite(selected)}
                  onEdit={() => setEditing({ uuid: selected.uuid, payload: payloadFromEntry(selected) })}
                  onDelete={() => void removeEntry(selected.uuid)}
                  onChangePassword={async (newPass) => {
                    await api.updateEntry(selected.uuid, { ...payloadFromEntry(selected), password: newPass });
                    await refresh();
                    notify("Новый пароль сохранён в запись");
                  }}
                />
              ) : (
                <div className="empty">Выберите запись слева или создайте новую.</div>
              )}
            </section>
          </>
        ) : (
          <section className="panel">
            {section === "generator" && <GeneratorPanel onUse={(v) => editing ? setEditing({ ...editing, payload: { ...editing.payload, password: v } }) : notify("Пароль скопирован: " + v)} onCopy={(v) => void copyValue("Пароль", v)} />}
            {section === "audit" && <AuditPanel entries={entries} />}
            {section === "ocr" && <OcrPanel onCreated={() => void refresh()} notify={notify} />}
            {section === "import" && <ImportPanel onDone={() => void refresh()} notify={notify} />}
            {section === "media" && <MediaPanel notify={notify} onPause={(p) => setLockPaused(p)} />}
            {section === "devices" && <DevicesPanel notify={notify} />}
            {section === "settings" && (
              <SettingsPanel
                theme={theme}
                setTheme={setTheme}
                autoLockMinutes={autoLockMinutes}
                setAutoLockMinutes={(n) => {
                  setAutoLockMinutes(n);
                  localStorage.setItem("vc.autolock", String(n));
                }}
                clipboardSeconds={clipboardSeconds}
                setClipboardSeconds={(n) => {
                  setClipboardSeconds(n);
                  localStorage.setItem("vc.clipboard", String(n));
                }}
                quickAvailable={quickAvailable}
                faviconsEnabled={faviconsEnabled}
                setFaviconsEnabled={(v) => {
                  setFaviconsEnabled(v);
                  localStorage.setItem("vc.favicons", v ? "1" : "0");
                }}
                savedVaults={savedVaults}
                onForgetVault={(p) => {
                  setSavedVaults((prev) => {
                    const next = prev.filter((x) => x !== p);
                    localStorage.setItem("vc.vaults", JSON.stringify(next));
                    return next;
                  });
                }}
                notify={notify}
                onEnableQuickUnlock={() => void enableQuickUnlock()}
                onDisableQuickUnlock={async () => {
                  await api.quickUnlockDisable();
                  setQuickAvailable(false);
                  notify("Quick Unlock отключён");
                }}
                info={info}
                vaultPath={vaultPath}
                lockPaused={lockPaused}
                setLockPaused={setLockPaused}
              />
            )}
          </section>
        )}
      </div>

      {editing && (
        <EntryEditor
          uuid={editing.uuid}
          payload={editing.payload}
          groups={groups}
          busy={busy}
          onChange={(p) => setEditing({ ...editing, payload: p })}
          onCancel={() => setEditing(null)}
          onSave={() => void saveEntry()}
        />
      )}

      {largeType && (
        <div className="large-type" onClick={() => setLargeType(null)}>
          <div className="large-type-box">
            <div className="large-type-value">{largeType}</div>
            <div className="hint">Нажмите в любом месте, чтобы закрыть</div>
          </div>
        </div>
      )}
      {toast && <div className="toast">{toast}</div>}
      {error && !locked && (
        <div className="toast error-toast" onClick={() => setError(null)}>
          {error}
        </div>
      )}
    </div>
  );
}

// ===================== Детали записи =====================

function EntryDetail(props: {
  entry: EntryView;
  totp: { code: string; remaining: number } | null;
  notify: (m: string) => void;
  onCopy: (label: string, value: string) => void;
  onLargeType: (v: string) => void;
  onToggleFavorite: () => void;
  onEdit: () => void;
  onDelete: () => void;
  onChangePassword: (newPass: string) => Promise<void>;
}) {
  const { entry, totp, onCopy, onLargeType } = props;
  const [revealed, setRevealed] = useState(false);
  const [attachments, setAttachments] = useState<AttachmentInfo[]>([]);
  const [attachPath, setAttachPath] = useState("");
  const [attachName, setAttachName] = useState("");
  const [downloadDir, setDownloadDir] = useState("");
  const [attachStatus, setAttachStatus] = useState("");
  const [autoTypeStatus, setAutoTypeStatus] = useState("");
  const [changeNewPass, setChangeNewPass] = useState("");
  const [changeStatus, setChangeStatus] = useState("");
  const changeUrl = entry.fields["VaultCore.ChangePasswordUrl"] || entry.url || "";

  const startChangePassword = async () => {
    try {
      const res = await api.generatePassword(20, true, true, false);
      setChangeNewPass(res.value);
      setChangeStatus(`Сгенерирован новый пароль (${res.entropyBits.toFixed(0)} бит). Откройте страницу смены пароля, сохраните его и подтвердите смену на сайте.`);
    } catch (e) {
      setChangeStatus(`Ошибка генерации: ${String(e)}`);
    }
  };

  const saveChangedPassword = async () => {
    if (!changeNewPass) return;
    try {
      await props.onChangePassword(changeNewPass);
      setChangeStatus("Новый пароль сохранён в запись VaultCore");
      setChangeNewPass("");
    } catch (e) {
      setChangeStatus(`Ошибка сохранения: ${String(e)}`);
    }
  };
  const standard = new Set(["Title", "UserName", "Password", "URL", "Notes", "otp", "VaultCore.Type", "VaultCore.Pinned"]);
  const extraFields = Object.entries(entry.fields).filter(([k]) => !standard.has(k));

  const reloadAttachments = useCallback(async () => {
    try {
      setAttachments(await api.entryAttachments(entry.uuid));
    } catch (e) {
      setAttachStatus(`Вложения: ${String(e)}`);
    }
  }, [entry.uuid]);

  useEffect(() => {
    setAttachStatus("");
    setAttachName("");
    setAttachPath("");
    void reloadAttachments();
  }, [reloadAttachments]);

  const addAttachment = async () => {
    if (!attachPath.trim()) return;
    try {
      const name = attachName.trim() || attachPath.trim().split(/[\\/]/).pop() || "attachment.bin";
      const info = await api.entryAddAttachment(entry.uuid, name, attachPath.trim());
      setAttachStatus(`Вложение «${info.name}» добавлено (${info.size} Б)`);
      setAttachName("");
      setAttachPath("");
      await reloadAttachments();
      props.notify("Вложение сохранено в KDBX");
    } catch (e) {
      setAttachStatus(`Ошибка вложения: ${String(e)}`);
    }
  };

  const saveAttachment = async (name: string) => {
    const dir = downloadDir.trim();
    if (!dir) {
      setAttachStatus("Укажите папку для сохранения вложения");
      return;
    }
    try {
      const dest = `${dir.replace(/[\\/]+$/, "")}\\${name}`;
      const bytes = await api.entryReadAttachment(entry.uuid, name, dest);
      setAttachStatus(`Сохранено ${bytes} Б → ${dest}`);
    } catch (e) {
      setAttachStatus(`Ошибка чтения вложения: ${String(e)}`);
    }
  };

  const removeAttachment = async (name: string) => {
    if (!window.confirm(`Удалить вложение «${name}»?`)) return;
    try {
      await api.entryRemoveAttachment(entry.uuid, name);
      await reloadAttachments();
      setAttachStatus(`Вложение «${name}» удалено`);
    } catch (e) {
      setAttachStatus(`Ошибка удаления: ${String(e)}`);
    }
  };

  const runAutoType = async () => {
    try {
      setAutoTypeStatus("Окно свёрнуто, ввод через 350 мс…");
      const title = await api.autoTypeEntry(entry.uuid);
      setAutoTypeStatus(`Auto-Type выполнен: ${title}`);
    } catch (e) {
      setAutoTypeStatus(`Auto-Type: ${String(e)}`);
    }
  };

  return (
    <div className="detail-inner">
      <div className="detail-head">
        <div>
          <h2>{entry.title || "(без названия)"}</h2>
          <div className="hint">
            {TYPE_LABELS[entry.entry_type] ?? entry.entry_type} · {entry.group_path || "Корень"} · изменено {entry.modified ?? "—"} · история: {entry.history_count}
          </div>
        </div>
        <div className="row gap">
          <button onClick={() => void runAutoType()} title="Свернуть VaultCore и ввести логин/пароль в активное окно (глобально: Ctrl+Shift+A)">
            Auto-Type
          </button>
          <button onClick={props.onToggleFavorite}>{entry.favorite ? "★ В избранном" : "☆ В избранное"}</button>
          <button onClick={props.onEdit}>Редактировать</button>
          <button className="danger" onClick={props.onDelete}>
            Удалить
          </button>
        </div>
      </div>
      {autoTypeStatus && <div className="hint">{autoTypeStatus}</div>}

      {entry.tags.length > 0 && (
        <div className="row wrap gap">
          {entry.tags.map((t) => (
            <span key={t} className="pill">
              #{t}
            </span>
          ))}
        </div>
      )}

      {entry.username && (
        <FieldRow label="Логин" value={entry.username} onCopy={() => onCopy("Логин", entry.username)} />
      )}
      {entry.password && (
        <div className="field-row">
          <span className="field-label">Пароль</span>
          <code className="field-value" style={{ color: revealed ? passwordStrengthColor(entry.password) : undefined }}>
            {revealed ? entry.password : "•".repeat(Math.min(entry.password.length, 24))}
          </code>
          <div className="row gap">
            <button className="small" onClick={() => setRevealed((v) => !v)}>
              {revealed ? "Скрыть" : "Показать"}
            </button>
            <button className="small" onClick={() => onCopy("Пароль", entry.password)}>
              Копировать
            </button>
            <button className="small" onClick={() => onLargeType(entry.password)}>
              Large Type
            </button>
          </div>
        </div>
      )}
      {entry.url && (
        <div>
          <FieldRow label="URL" value={entry.url} onCopy={() => onCopy("URL", entry.url)} />
          <div className="row gap wrap">
            <button className="small" onClick={() => void api.openExternal(entry.url).catch((e) => setChangeStatus(String(e)))}>
              Открыть сайт в браузере
            </button>
          </div>
        </div>
      )}
      {entry.entry_type === "login" && (
        <div className="field-row column">
          <span className="field-label">Change-Password Helper</span>
          <div className="row gap wrap">
            <button className="small" onClick={() => void startChangePassword()}>
              Сгенерировать новый пароль и открыть смену
            </button>
            {changeUrl && (
              <button className="small" onClick={() => void api.openExternal(changeUrl).catch((e) => setChangeStatus(String(e)))}>
                Открыть страницу смены пароля
              </button>
            )}
          </div>
          {changeNewPass && (
            <>
              <code className="field-value" style={{ color: passwordStrengthColor(changeNewPass) }}>
                {changeNewPass}
              </code>
              <div className="row gap wrap">
                <button className="small" onClick={() => onCopy("Новый пароль", changeNewPass)}>
                  Копировать новый пароль
                </button>
                <button className="small primary" onClick={() => void saveChangedPassword()}>
                  Сохранить новый пароль в запись
                </button>
              </div>
            </>
          )}
          {changeStatus && <div className="hint">{changeStatus}</div>}
        </div>
      )}
      {entry.otp && (
        <div className="field-row">
          <span className="field-label">2FA код</span>
          <code className="field-value totp">{totp ? `${totp.code} (${totp.remaining} с)` : "…"}</code>
          <div className="row gap">
            <button className="small" onClick={() => onCopy("TOTP", totp?.code ?? "")}>
              Копировать
            </button>
            <button className="small" onClick={() => onLargeType(totp?.code ?? "")}>
              Large Type
            </button>
          </div>
        </div>
      )}
      {extraFields.map(([k, v]) => (
        <FieldRow
          key={k}
          label={k.replace("VaultCore.", "")}
          value={k.includes("Password") || k.includes("PrivateKey") || k.includes("CVV") || k.includes("MasterKey") ? "•".repeat(Math.min(v.length, 16)) : v}
          onCopy={() => onCopy(k, v)}
        />
      ))}
      {entry.notes && (
        <div className="field-row column">
          <span className="field-label">Заметки</span>
          <pre className="notes">{entry.notes}</pre>
        </div>
      )}
      <div className="field-row column">
        <span className="field-label">Вложения KDBX (до 10 МБ на файл)</span>
        {attachments.length === 0 && <div className="hint">Вложений нет.</div>}
        {attachments.map((a) => (
          <div key={a.name} className="row gap wrap">
            <span className="pill">
              {a.name} · {(a.size / 1024).toFixed(1)} КБ
            </span>
            <button className="small" onClick={() => void saveAttachment(a.name)}>
              Сохранить в папку
            </button>
            <button className="small danger" onClick={() => void removeAttachment(a.name)}>
              Удалить
            </button>
          </div>
        ))}
        <div className="row gap wrap">
          <input className="grow" value={attachPath} onChange={(e) => setAttachPath(e.target.value)} placeholder="Путь к файлу для вложения (≤ 10 МБ)" />
          <input value={attachName} onChange={(e) => setAttachName(e.target.value)} placeholder="Имя в KDBX (необязательно)" />
          <button className="small primary" disabled={!attachPath.trim()} onClick={() => void addAttachment()}>
            Прикрепить
          </button>
        </div>
        <div className="row gap wrap">
          <input className="grow" value={downloadDir} onChange={(e) => setDownloadDir(e.target.value)} placeholder="Папка для сохранения вложений (например C:\Temp)" />
        </div>
        {attachStatus && <div className="hint">{attachStatus}</div>}
      </div>
    </div>
  );
}

function FieldRow(props: { label: string; value: string; onCopy: () => void }) {
  return (
    <div className="field-row">
      <span className="field-label">{props.label}</span>
      <code className="field-value">{props.value}</code>
      <button className="small" onClick={props.onCopy}>
        Копировать
      </button>
    </div>
  );
}

// ===================== Редактор записи =====================

function EntryEditor(props: {
  uuid: string | null;
  payload: EntryPayload;
  groups: GroupView[];
  busy: boolean;
  onChange: (p: EntryPayload) => void;
  onCancel: () => void;
  onSave: () => void;
}) {
  const { payload, onChange } = props;
  const [templates, setTemplates] = useState<EntryTemplate[]>([]);
  useEffect(() => {
    api.entryTemplates().then(setTemplates).catch(() => setTemplates([]));
  }, []);
  const set = (patch: Partial<EntryPayload>) => onChange({ ...payload, ...patch });
  const hints = EXTRA_FIELD_HINTS[payload.entry_type] ?? [];
  const setExtra = (key: string, value: string) => set({ extra: { ...payload.extra, [key]: value } });
  const applyTemplate = (id: string) => {
    const t = templates.find((x) => x.id === id);
    if (!t) return;
    const extra: Record<string, string> = { ...payload.extra };
    let title = payload.title;
    for (const [k, v] of Object.entries(t.fields)) {
      if (k === "Title") {
        if (!title.trim()) title = v;
      } else if (k === "VaultCore.Type") {
        continue;
      } else {
        extra[k] = v;
      }
    }
    onChange({
      ...payload,
      title,
      entry_type: t.entry_type,
      extra,
      tags: Array.from(new Set([...payload.tags, ...t.tags])),
    });
  };
  return (
    <div className="modal-backdrop">
      <div className="modal">
        <h3>{props.uuid ? "Редактировать запись" : "Новая запись"}</h3>
        {templates.length > 0 && (
          <label>
            Шаблон документа РФ / карточки
            <select defaultValue="" onChange={(e) => { applyTemplate(e.target.value); e.currentTarget.value = ""; }}>
              <option value="">— выбрать шаблон —</option>
              {templates.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.title} — {t.description}
                </option>
              ))}
            </select>
          </label>
        )}
        <div className="form-grid">
          <label>
            Название
            <input value={payload.title} onChange={(e) => set({ title: e.target.value })} autoFocus />
          </label>
          <label>
            Тип
            <select value={payload.entry_type} onChange={(e) => set({ entry_type: e.target.value })}>
              {Object.entries(TYPE_LABELS).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </select>
          </label>
          <label>
            Логин
            <input value={payload.username} onChange={(e) => set({ username: e.target.value })} />
          </label>
          <label>
            Пароль
            <input value={payload.password} onChange={(e) => set({ password: e.target.value })} style={{ color: passwordStrengthColor(payload.password) }} />
          </label>
          <label>
            URL
            <input value={payload.url} onChange={(e) => set({ url: e.target.value })} />
          </label>
          <label>
            Папка (через /)
            <input value={payload.group_path.join("/")} onChange={(e) => set({ group_path: e.target.value.split("/").map((s) => s.trim()).filter(Boolean) })} placeholder="Accounts/Work" />
          </label>
          <label>
            Теги (через запятую)
            <input value={payload.tags.join(", ")} onChange={(e) => set({ tags: e.target.value.split(",").map((s) => s.trim()).filter(Boolean) })} />
          </label>
          <label>
            2FA URI (otpauth:// / steam://)
            <input value={payload.otp} onChange={(e) => set({ otp: e.target.value })} placeholder="otpauth://totp/…" />
          </label>
          <label className="checkbox">
            <input type="checkbox" checked={payload.favorite} onChange={(e) => set({ favorite: e.target.checked })} /> В избранное
          </label>
        </div>
        {hints.length > 0 && (
          <div className="form-grid">
            {hints.map((h) => (
              <label key={h.key}>
                {h.label}
                <input value={payload.extra[h.key] ?? ""} onChange={(e) => setExtra(h.key, e.target.value)} />
              </label>
            ))}
          </div>
        )}
        <label>
          Заметки
          <textarea rows={3} value={payload.notes} onChange={(e) => set({ notes: e.target.value })} />
        </label>
        <div className="row gap end">
          <button onClick={props.onCancel}>Отмена</button>
          <button className="primary" disabled={props.busy || !payload.title} onClick={props.onSave}>
            Сохранить
          </button>
        </div>
      </div>
    </div>
  );
}

// ===================== Генератор =====================

function GeneratorPanel(props: { onUse: (v: string) => void; onCopy: (v: string) => void }) {
  const [mode, setMode] = useState<"password" | "passphrase">("password");
  const [length, setLength] = useState(20);
  const [symbols, setSymbols] = useState(true);
  const [digits, setDigits] = useState(true);
  const [avoidAmbiguous, setAvoidAmbiguous] = useState(false);
  const [words, setWords] = useState(6);
  const [russian, setRussian] = useState(true);
  const [includeNumber, setIncludeNumber] = useState(false);
  const [result, setResult] = useState<{ value: string; entropyBits: number } | null>(null);
  const [error, setError] = useState<string | null>(null);

  const generate = async () => {
    setError(null);
    try {
      const res =
        mode === "password"
          ? await api.generatePassword(length, symbols, digits, avoidAmbiguous)
          : await api.generatePassphrase(words, russian, "-", includeNumber);
      setResult(res);
    } catch (e) {
      setError(String(e));
    }
  };
  useEffect(() => {
    void generate();
  }, [mode, length, symbols, digits, avoidAmbiguous, words, russian, includeNumber]);

  return (
    <div className="panel-inner">
      <h2>Генератор паролей и Diceware-пассфраз</h2>
      <div className="row gap">
        <button className={mode === "password" ? "chip active" : "chip"} onClick={() => setMode("password")}>
          Пароль
        </button>
        <button className={mode === "passphrase" ? "chip active" : "chip"} onClick={() => setMode("passphrase")}>
          Пассфраза (RU/EN)
        </button>
      </div>
      {mode === "password" ? (
        <div className="form-grid">
          <label>
            Длина: {length}
            <input type="range" min={8} max={64} value={length} onChange={(e) => setLength(Number(e.target.value))} />
          </label>
          <label className="checkbox">
            <input type="checkbox" checked={symbols} onChange={(e) => setSymbols(e.target.checked)} /> Символы
          </label>
          <label className="checkbox">
            <input type="checkbox" checked={digits} onChange={(e) => setDigits(e.target.checked)} /> Цифры
          </label>
          <label className="checkbox">
            <input type="checkbox" checked={avoidAmbiguous} onChange={(e) => setAvoidAmbiguous(e.target.checked)} /> Без неоднозначных (Il1O0)
          </label>
        </div>
      ) : (
        <div className="form-grid">
          <label>
            Слов: {words}
            <input type="range" min={3} max={12} value={words} onChange={(e) => setWords(Number(e.target.value))} />
          </label>
          <label className="checkbox">
            <input type="checkbox" checked={russian} onChange={(e) => setRussian(e.target.checked)} /> Русский словарь (2048 слов)
          </label>
          <label className="checkbox">
            <input type="checkbox" checked={includeNumber} onChange={(e) => setIncludeNumber(e.target.checked)} /> Добавить число
          </label>
        </div>
      )}
      {error && <div className="error">{error}</div>}
      {result && (
        <div className="generator-result">
          <code>{result.value}</code>
          <div className="row gap">
            <span className="pill">Энтропия: {result.entropyBits.toFixed(1)} бит</span>
            <button className="small" onClick={() => props.onCopy(result.value)}>
              Копировать
            </button>
            <button className="small" onClick={() => props.onUse(result.value)}>
              Использовать
            </button>
          </div>
        </div>
      )}
      <p className="hint">Криптостойкий источник — OsRng; для пассфраз используется словарь EFF Large Wordlist (7776 слов) и русский список 2048 слов.</p>
    </div>
  );
}

// ===================== Аудит =====================

function AuditPanel(props: { entries: EntryView[] }) {
  const [report, setReport] = useState<AuditReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [hibpBusy, setHibpBusy] = useState(false);
  const [hibpStatus, setHibpStatus] = useState("");
  const [hibpHits, setHibpHits] = useState<{ title: string; count: number }[]>([]);
  useEffect(() => {
    api.auditVault().then(setReport).catch((e) => setError(String(e)));
  }, [props.entries]);

  const checkHibp = async () => {
    const logins = props.entries.filter((e) => (e.entry_type === "" || e.entry_type === "login") && e.password);
    if (logins.length === 0) {
      setHibpStatus("Нет логинов с паролями для проверки");
      return;
    }
    if (
      !window.confirm(
        `Отправить первые 5 hex-символов SHA-1 для ${logins.length} паролей на api.pwnedpasswords.com (k-anonymity, сами пароли не передаются)?`,
      )
    ) {
      return;
    }
    setHibpBusy(true);
    setHibpStatus("Проверка HIBP (k-anonymity)…");
    setHibpHits([]);
    try {
      const counts = await api.hibpCheckPasswords(logins.map((e) => e.password));
      const hits = logins
        .map((e, i) => ({ title: e.title || "(без названия)", count: counts[i] ?? 0 }))
        .filter((h) => h.count > 0)
        .sort((a, b) => b.count - a.count);
      setHibpHits(hits);
      setHibpStatus(hits.length > 0 ? `Найдено в утечках: ${hits.length} из ${logins.length}` : `Утечек не найдено (${logins.length} паролей)`);
    } catch (e) {
      setHibpStatus(`Ошибка HIBP: ${String(e)}`);
    } finally {
      setHibpBusy(false);
    }
  };

  return (
    <div className="panel-inner">
      <h2>Аудит безопасности (локальный zxcvbn)</h2>
      {error && <div className="error">{error}</div>}
      {report && (
        <>
          <div className="score-card">
            <div className="score-value">{report.score}</div>
            <div>
              <strong>Security Score / 100</strong>
              <div className="hint">Проверено логинов: {report.total_login_entries}. Локальный аудит не использует сеть.</div>
            </div>
          </div>
          <div className="row gap wrap">
            <button disabled={hibpBusy} onClick={() => void checkHibp()}>
              {hibpBusy ? "Проверка HIBP…" : "Проверить утечки HIBP (k-anonymity, опционально)"}
            </button>
            {hibpStatus && <span className="hint">{hibpStatus}</span>}
          </div>
          {hibpHits.length > 0 && (
            <div className="audit-row">
              {hibpHits.map((h) => (
                <div key={h.title}>
                  <strong>{h.title}</strong> — встречается в утечках {h.count.toLocaleString("ru-RU")} раз
                </div>
              ))}
            </div>
          )}
          <AuditList title="Слабые пароли" items={report.weak.map((f) => ({ ...f, reason: f.reason }))} />
          <AuditList title="Устаревшие (> 1 года)" items={report.old} />
          <AuditList title="Истёк срок действия" items={report.expired} />
          <h3>Повторно используемые пароли: {report.reused.length}</h3>
          {report.reused.map((r) => (
            <div key={r.fingerprint} className="audit-row">
              <strong>{r.count}×</strong> {r.entries.join(", ")} <span className="hint">({r.fingerprint})</span>
            </div>
          ))}
          <h3>Здоровье записей (0–100): {report.health.length}</h3>
          {report.health
            .filter((h) => h.score < 100 || h.details.length > 0)
            .map((h) => (
              <div key={h.uuid} className="audit-row">
                <strong>{h.title || h.uuid}</strong> — {h.score}/100
                {h.details.length > 0 ? ` · ${h.details.join("; ")}` : ""}
              </div>
            ))}
          <h3>Дубликаты (логин + пароль): {report.duplicates.length}</h3>
          {report.duplicates.map((d) => (
            <div key={d.key} className="audit-row">
              <strong>{d.entries.length}×</strong> {d.entries.join(", ")} <span className="hint">{d.reason}</span>
            </div>
          ))}
          {report.weak.length === 0 &&
            report.reused.length === 0 &&
            report.old.length === 0 &&
            report.expired.length === 0 &&
            report.duplicates.length === 0 && <div className="empty">Проблем не найдено 🎉</div>}
        </>
      )}
    </div>
  );
}

function AuditList(props: { title: string; items: { uuid: string; title: string; reason: string }[] }) {
  if (props.items.length === 0) return null;
  return (
    <>
      <h3>
        {props.title}: {props.items.length}
      </h3>
      {props.items.map((f) => (
        <div key={f.uuid} className="audit-row">
          <strong>{f.title || f.uuid}</strong> — {f.reason}
        </div>
      ))}
    </>
  );
}

// ===================== OCR =====================

function OcrPanel(props: { onCreated: () => void; notify: (m: string) => void }) {
  const [text, setText] = useState("");
  const [candidates, setCandidates] = useState<OcrCandidate[]>([]);
  const [qrCodes, setQrCodes] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [imageBusy, setImageBusy] = useState(false);
  const [screen, setScreen] = useState<ScreenCapture | null>(null);
  const [selection, setSelection] = useState<{ x: number; y: number; w: number; h: number } | null>(null);
  const [qrStatus, setQrStatus] = useState("");
  const dragStart = useRef<{ x: number; y: number } | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const screenImgRef = useRef<HTMLImageElement>(null);

  const runParse = async () => {
    setBusy(true);
    setError(null);
    try {
      setCandidates(await api.parseOcr(text));
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const runOcrBase64 = async (dataUrl: string) => {
    setImageBusy(true);
    setError(null);
    try {
      const res = await api.ocrImage(dataUrl);
      setText(res.text);
      setCandidates(res.candidates);
      setQrCodes(res.qrCodes ?? []);
      if (res.candidates.length === 0) props.notify("Текст распознан, но реквизиты не найдены — можно поправить текст вручную");
      if ((res.qrCodes ?? []).length > 0) props.notify(`QR/штрихкод распознан: ${(res.qrCodes ?? []).length}`);
    } catch (e) {
      setError(String(e));
    } finally {
      setImageBusy(false);
    }
  };

  const handleImage = async (file: File) => {
    setImageBusy(true);
    setError(null);
    try {
      const dataUrl = await new Promise<string>((resolve, reject) => {
        const fr = new FileReader();
        fr.onload = () => resolve(String(fr.result));
        fr.onerror = () => reject(new Error("не удалось прочитать файл"));
        fr.readAsDataURL(file);
      });
      await runOcrBase64(dataUrl);
    } catch (e) {
      setError(String(e));
      setImageBusy(false);
    }
  };

  const startScreenCapture = async () => {
    setError(null);
    setImageBusy(true);
    try {
      const cap = await api.captureScreen();
      setSelection(null);
      setScreen(cap);
    } catch (e) {
      setError(String(e));
    } finally {
      setImageBusy(false);
    }
  };

  const cropAndOcr = async () => {
    if (!screen || !selection || selection.w < 4 || selection.h < 4 || !screenImgRef.current) {
      setError("Выделите область на скриншоте мышью");
      return;
    }
    const imgEl = screenImgRef.current;
    const rect = imgEl.getBoundingClientRect();
    const sx = (selection.x / rect.width) * screen.width;
    const sy = (selection.y / rect.height) * screen.height;
    const sw = Math.max(1, (selection.w / rect.width) * screen.width);
    const sh = Math.max(1, (selection.h / rect.height) * screen.height);
    const image = new Image();
    image.src = screen.png_base64;
    await new Promise<void>((resolve, reject) => {
      image.onload = () => resolve();
      image.onerror = () => reject(new Error("скриншот не загрузился"));
    });
    const canvas = document.createElement("canvas");
    canvas.width = Math.round(sw);
    canvas.height = Math.round(sh);
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      setError("Canvas недоступен");
      return;
    }
    ctx.drawImage(image, sx, sy, sw, sh, 0, 0, canvas.width, canvas.height);
    const dataUrl = canvas.toDataURL("image/png");
    setScreen(null);
    setSelection(null);
    await runOcrBase64(dataUrl);
  };

  const createQrEntry = async (value: string) => {
    const isOtp = value.startsWith("otpauth://") || value.startsWith("steam://");
    if (!isOtp) {
      setQrStatus("Этот QR не является otpauth:// — скопируйте значение вручную");
      return;
    }
    try {
      let title = "2FA";
      try {
        const u = new URL(value.replace(/^steam:\/\//, "otpauth://totp/Steam:"));
        title = decodeURIComponent(u.pathname.replace(/^\//, "").split(":")[0] || "2FA");
      } catch {
        /* оставляем title по умолчанию */
      }
      await api.createEntry({
        ...EMPTY_PAYLOAD,
        title: title || "2FA",
        otp: value,
        entry_type: "login",
        group_path: ["OCR"],
        tags: ["qr", "2fa"],
      });
      setQrStatus(`Создана запись 2FA: ${title}`);
      props.notify("Запись 2FA создана из QR");
      props.onCreated();
    } catch (e) {
      setQrStatus(`Ошибка: ${String(e)}`);
    }
  };

  const createFromCandidate = async (c: OcrCandidate) => {
    const payload: EntryPayload = {
      title: c.title,
      username: c.fields["UserName"] ?? "",
      password: c.fields["Password"] ?? "",
      url: c.fields["URL"] ?? "",
      notes: c.fields["Notes"] ?? "",
      otp: c.fields["otp"] ?? "",
      entry_type: c.entry_type,
      group_path: ["OCR"],
      tags: ["ocr"],
      favorite: false,
      extra: Object.fromEntries(Object.entries(c.fields).filter(([k]) => !["UserName", "Password", "URL", "Notes", "otp"].includes(k))),
    };
    try {
      await api.createEntry(payload);
      props.notify(`Создана запись: ${c.title}`);
      props.onCreated();
    } catch (e) {
      setError(String(e));
    }
  };

  return (
    <div className="panel-inner">
      <h2>Офлайн-OCR → поля по KDBX_SCHEMA</h2>
      <p className="hint">
        Вставьте изображение (Ctrl+V), перетащите файл сюда или выберите его — Windows.Media.Ocr распознает текст локально (0 байт в интернет). Можно
        вставить сырой текст вручную: карты (Луна), паспорт РФ/MRZ, СНИЛС/ИНН, ВУ, реквизиты, Wi-Fi, логины, 2FA recovery-коды.
      </p>
      <div
        className="dropzone"
        onDragOver={(e) => e.preventDefault()}
        onDrop={(e) => {
          e.preventDefault();
          const f = e.dataTransfer.files?.[0];
          if (f) void handleImage(f);
        }}
        onPaste={(e) => {
          const item = Array.from(e.clipboardData.items).find((i) => i.type.startsWith("image/"));
          const f = item?.getAsFile();
          if (f) void handleImage(f);
        }}
        tabIndex={0}
      >
        {imageBusy ? "Распознавание…" : "Перетащите изображение, вставьте Ctrl+V, выберите файл или"}
        <button className="small" onClick={() => fileRef.current?.click()}>
          выбрать файл
        </button>
        <button className="small" disabled={imageBusy} onClick={() => void startScreenCapture()}>
          снять область экрана
        </button>
        <input ref={fileRef} type="file" accept="image/*" hidden onChange={(e) => e.target.files?.[0] && void handleImage(e.target.files[0])} />
      </div>
      {screen && (
        <div className="screen-snipper">
          <div className="hint">Выделите мышью область экрана для OCR/QR (Windows.Media.Ocr + rqrr, офлайн)</div>
          <div
            className="screen-wrap"
            onMouseDown={(e) => {
              const img = screenImgRef.current;
              if (!img) return;
              const r = img.getBoundingClientRect();
              const x = Math.max(0, Math.min(r.width, e.clientX - r.left));
              const y = Math.max(0, Math.min(r.height, e.clientY - r.top));
              dragStart.current = { x, y };
              setSelection({ x, y, w: 0, h: 0 });
            }}
            onMouseMove={(e) => {
              const img = screenImgRef.current;
              if (!img || !dragStart.current) return;
              const r = img.getBoundingClientRect();
              const x = Math.max(0, Math.min(r.width, e.clientX - r.left));
              const y = Math.max(0, Math.min(r.height, e.clientY - r.top));
              const s = dragStart.current;
              setSelection({ x: Math.min(s.x, x), y: Math.min(s.y, y), w: Math.abs(x - s.x), h: Math.abs(y - s.y) });
            }}
            onMouseUp={() => {
              dragStart.current = null;
            }}
          >
            <img ref={screenImgRef} src={screen.png_base64} alt="Скриншот экрана" draggable={false} />
            {selection && selection.w > 0 && selection.h > 0 && (
              <div
                className="screen-selection"
                style={{ left: selection.x, top: selection.y, width: selection.w, height: selection.h }}
              />
            )}
          </div>
          <div className="row gap">
            <button className="primary" disabled={imageBusy || !selection} onClick={() => void cropAndOcr()}>
              Распознать выделенное
            </button>
            <button onClick={() => { setScreen(null); setSelection(null); }}>Отмена</button>
          </div>
        </div>
      )}
      {qrCodes.length > 0 && (
        <div className="candidate">
          <strong>QR / штрихкоды</strong>
          {qrCodes.map((code, i) => (
            <div key={i} className="row gap wrap">
              <code style={{ wordBreak: "break-all", flex: 1 }}>{code}</code>
              <button className="small" onClick={() => { navigator.clipboard?.writeText(code).catch(() => undefined); props.notify("Скопировано"); }}>
                Копировать
              </button>
              {(code.startsWith("otpauth://") || code.startsWith("steam://")) && (
                <button className="small primary" onClick={() => void createQrEntry(code)}>
                  Создать запись 2FA
                </button>
              )}
            </div>
          ))}
          {qrStatus && <div className="hint">{qrStatus}</div>}
        </div>
      )}
      <textarea rows={6} value={text} onChange={(e) => setText(e.target.value)} placeholder="Или вставьте распознанный текст сюда…" />
      <div className="row gap">
        <button className="primary" disabled={busy || !text.trim()} onClick={() => void runParse()}>
          Разобрать поля
        </button>
      </div>
      {error && <div className="error">{error}</div>}
      {candidates.map((c, i) => (
        <div key={i} className="candidate">
          <div className="row gap">
            <strong>{c.title}</strong>
            <span className={c.confidence === "validated" ? "pill ok" : "pill warn"}>{c.confidence === "validated" ? "проверено" : "проверить вручную"}</span>
            <span className="pill">{c.doc_type}</span>
          </div>
          <table className="fields-table">
            <tbody>
              {Object.entries(c.fields).map(([k, v]) => (
                <tr key={k}>
                  <td>{k}</td>
                  <td>
                    <code>{v}</code>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {c.warnings.length > 0 && <div className="hint warn-text">{c.warnings.join("; ")}</div>}
          <button className="small primary" onClick={() => void createFromCandidate(c)}>
            Создать запись
          </button>
        </div>
      ))}
    </div>
  );
}

// ===================== Импорт =====================

function ImportPanel(props: { onDone: () => void; notify: (m: string) => void }) {
  const [paths, setPaths] = useState("");
  const [summary, setSummary] = useState<ImportSummary | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const run = async () => {
    const list = paths.split("\n").map((s) => s.trim()).filter(Boolean);
    if (list.length === 0) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.importFiles(list, ["Imported"]);
      setSummary(res);
      props.notify(`Импортировано ${res.imported} записей`);
      props.onDone();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="panel-inner">
      <h2>Импорт Уровень 1A (встроен в приложение, 0 срабатываний антивирусов)</h2>
      <p className="hint">
        Поддерживаются: CSV из Chrome/Edge/Яндекс.Браузера/Brave/Opera/Vivaldi; Bitwarden JSON; KeePass XML; Firefox `logins.json` (открытые
        профили). Дедупликация по (eTLD+1, username) в core-rust.
      </p>
      <textarea rows={5} value={paths} onChange={(e) => setPaths(e.target.value)} placeholder={"C:\\Users\\me\\Downloads\\passwords.csv\nC:\\Users\\me\\bitwarden_export.json"} />
      <div className="row gap">
        <button className="primary" disabled={busy || !paths.trim()} onClick={() => void run()}>
          Импортировать
        </button>
      </div>
      {error && <div className="error">{error}</div>}
      {summary && (
        <div className="summary">
          Разобрано: {summary.total_parsed}, импортировано: {summary.imported}, пропущено дублей: {summary.skipped_duplicates}
          {summary.errors.length > 0 && <pre className="notes">{summary.errors.join("\n")}</pre>}
        </div>
      )}
      <p className="hint">Уровень 1B (29 браузеров, DPAPI/App-Bound): опциональный отдельный `vaultcore-browser-pull.exe` (browser-importer/, Go), не входит в MSI.</p>
    </div>
  );
}

// ===================== Медиа-сейф =====================

function MediaPanel(props: { notify: (m: string) => void; onPause: (p: boolean) => void }) {
  const [keyHex, setKeyHex] = useState("");
  const [opened, setOpened] = useState(false);
  const [items, setItems] = useState<MediaItem[]>([]);
  const [previews, setPreviews] = useState<Record<string, string>>({});
  const [stats, setStats] = useState<StorageStats | null>(null);
  const [importPath, setImportPath] = useState("");
  const [kind, setKind] = useState("photo");
  const [streamUrl, setStreamUrl] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [exportDir, setExportDir] = useState("");
  const [albumFilter, setAlbumFilter] = useState("");
  const [tagFilter, setTagFilter] = useState("");
  const [editingLabels, setEditingLabels] = useState<Record<string, { album: string; tags: string }>>({});
  const [status, setStatus] = useState("");

  const refresh = async () => {
    const list = await api.mediaList();
    setItems(list);
    setStats(await api.mediaStats());
    const entries = await Promise.all(
      list.map(async (m) => {
        if (!m.has_preview) return [m.id, ""] as const;
        const data = await api.mediaPreview(m.id).catch(() => null);
        return [m.id, data ?? ""] as const;
      }),
    );
    setPreviews(Object.fromEntries(entries.filter(([, v]) => v)));
  };
  const open = async () => {
    setError(null);
    setBusy(true);
    try {
      await api.mediaOpen(keyHex.trim());
      setOpened(true);
      await refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };
  const doImport = async () => {
    setError(null);
    setBusy(true);
    props.onPause(true);
    try {
      const item = await api.mediaImport(importPath.trim(), kind);
      setImportPath("");
      await refresh();
      props.notify(
        item.kind === "photo"
          ? "Фото перекодировано в WebP (EXIF/GPS удалены), превью создано, файл зашифрован в .vcm"
          : "Файл зашифрован в .vcm",
      );
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
      props.onPause(false);
    }
  };
  const play = async (id: string) => {
    try {
      await api.mediaStreamStop();
      const info = await api.mediaStreamStart(id);
      setStreamUrl(`${info.url}?token=${encodeURIComponent(info.token)}`);
      props.onPause(true);
    } catch (e) {
      setError(String(e));
    }
  };
  const stop = async () => {
    await api.mediaStreamStop();
    setStreamUrl(null);
    props.onPause(false);
  };
  const saveLabels = async (m: MediaItem) => {
    const draft = editingLabels[m.id] ?? { album: m.album, tags: m.tags.join(", ") };
    try {
      await api.mediaSetLabels(
        m.id,
        draft.album,
        draft.tags
          .split(",")
          .map((t) => t.trim())
          .filter(Boolean),
      );
      setEditingLabels((prev) => {
        const next = { ...prev };
        delete next[m.id];
        return next;
      });
      await refresh();
      props.notify("Альбом и теги сохранены (зашифрованный .vmi)");
    } catch (e) {
      setError(String(e));
    }
  };
  const removeItem = async (m: MediaItem) => {
    if (!window.confirm(`Удалить медиа-блоб ${m.id.slice(0, 8)}… (и его превью/метки)?`)) return;
    try {
      await api.mediaRemove(m.id);
      await refresh();
      props.notify("Медиа-блоб удалён");
    } catch (e) {
      setError(String(e));
    }
  };
  const exportAll = async () => {
    const ids = filteredItems.map((m) => m.id);
    if (!exportDir.trim() || ids.length === 0) {
      setStatus("Укажите папку экспорта и наличие медиа для экспорта");
      return;
    }
    setBusy(true);
    props.onPause(true);
    try {
      const written = await api.mediaExportBulk(ids, exportDir.trim());
      setStatus(`Экспортировано файлов: ${written.length} → ${exportDir.trim()}`);
      props.notify(`Массовый экспорт: ${written.length} файлов`);
    } catch (e) {
      setStatus(`Ошибка экспорта: ${String(e)}`);
    } finally {
      setBusy(false);
      props.onPause(false);
    }
  };

  const albums = useMemo(() => Array.from(new Set(items.map((m) => m.album).filter(Boolean))), [items]);
  const tags = useMemo(() => Array.from(new Set(items.flatMap((m) => m.tags))), [items]);
  const filteredItems = useMemo(
    () =>
      items.filter(
        (m) => (!albumFilter || m.album === albumFilter) && (!tagFilter || m.tags.includes(tagFilter)),
      ),
    [items, albumFilter, tagFilter],
  );

  if (!opened) {
    return (
      <div className="panel-inner">
        <h2>Медиа-сейф (.vcm, XChaCha20-Poly1305, чанки 1 МиБ, до 4 ГиБ)</h2>
        <p className="hint">Введите 64 hex-символа ключа `VaultCore.MediaVault.MasterKey` (хранится в vault.kdbx с ProtectInMemory).</p>
        <label>
          MediaVault MasterKey (hex)
          <input value={keyHex} onChange={(e) => setKeyHex(e.target.value)} placeholder="64 hex-символа" />
        </label>
        {error && <div className="error">{error}</div>}
        <button className="primary" disabled={busy || keyHex.trim().length !== 64} onClick={() => void open()}>
          Открыть Медиа-сейф
        </button>
      </div>
    );
  }
  return (
    <div className="panel-inner">
      <h2>Медиа-сейф</h2>
      {stats && (
        <div className="stats-grid">
          <div className="stat">
            <span>Файлов</span>
            <strong>{stats.media_files}</strong>
          </div>
          <div className="stat">
            <span>Фото</span>
            <strong>{(stats.photo_bytes / 1024 / 1024).toFixed(1)} МБ</strong>
          </div>
          <div className="stat">
            <span>Видео</span>
            <strong>{(stats.video_bytes / 1024 / 1024).toFixed(1)} МБ</strong>
          </div>
          <div className="stat">
            <span>Кэш превью</span>
            <strong>{(stats.preview_bytes / 1024).toFixed(0)} КБ</strong>
          </div>
          <div className="stat">
            <span>Свободно на диске</span>
            <strong>{(stats.disk_available_bytes / 1024 / 1024 / 1024).toFixed(1)} ГБ</strong>
          </div>
          <div className="stat">
            <span>Квота</span>
            <strong>{stats.quota_bytes ? `${(stats.quota_bytes / 1024 ** 3).toFixed(1)} ГБ` : "без лимита"}</strong>
          </div>
        </div>
      )}
      <div className="row gap wrap">
        <input className="grow" value={importPath} onChange={(e) => setImportPath(e.target.value)} placeholder="Путь к фото/видео для шифрования в .vcm" />
        <select value={kind} onChange={(e) => setKind(e.target.value)}>
          <option value="photo">Фото (EXIF→WebP + превью)</option>
          <option value="video">Видео</option>
          <option value="other">Другое</option>
        </select>
        <button className="primary" disabled={busy || !importPath.trim()} onClick={() => void doImport()}>
          Импортировать
        </button>
        <button
          onClick={async () => {
            const n = await api.mediaClearPreviews();
            props.notify(`Очищено превью: ${n}`);
            await refresh();
          }}
        >
          Очистить кэш превью
        </button>
      </div>
      <div className="row gap wrap">
        <input className="grow" value={exportDir} onChange={(e) => setExportDir(e.target.value)} placeholder="Папка для массового экспорта (например C:\\Temp\\export)" />
        <button disabled={busy || filteredItems.length === 0} onClick={() => void exportAll()}>
          Экспортировать все ({filteredItems.length})
        </button>
      </div>
      {status && <div className="hint">{status}</div>}
      <div className="row gap wrap">
        <select value={albumFilter} onChange={(e) => setAlbumFilter(e.target.value)}>
          <option value="">Все альбомы</option>
          {albums.map((a) => (
            <option key={a} value={a}>
              {a}
            </option>
          ))}
        </select>
        <select value={tagFilter} onChange={(e) => setTagFilter(e.target.value)}>
          <option value="">Все теги</option>
          {tags.map((t) => (
            <option key={t} value={t}>
              #{t}
            </option>
          ))}
        </select>
        {(albumFilter || tagFilter) && (
          <button
            className="small"
            onClick={() => {
              setAlbumFilter("");
              setTagFilter("");
            }}
          >
            Сбросить фильтр
          </button>
        )}
      </div>
      {error && <div className="error">{error}</div>}
      {streamUrl && (
        <div className="video-box">
          {/* Поток идёт с loopback 127.0.0.1 + одноразовый Bearer-токен, без записи на диск */}
          <video src={streamUrl} controls autoPlay onEnded={() => void stop()} style={{ width: "100%", maxHeight: 360, background: "#000" }} />
          <div className="row gap">
            <span className="pill">Loopback Range-поток (расшифровка на лету)</span>
            <button className="small" onClick={() => void stop()}>
              Остановить
            </button>
          </div>
        </div>
      )}
      <div className="media-grid">
        {filteredItems.map((m) => {
          const draft = editingLabels[m.id] ?? { album: m.album, tags: m.tags.join(", ") };
          return (
            <div key={m.id} className="media-card">
              <div className="media-thumb">
                {previews[m.id] ? (
                  <img src={previews[m.id]} alt="Зашифрованное превью" style={{ width: "100%", height: "100%", objectFit: "cover", borderRadius: 8 }} />
                ) : m.kind === "video" ? (
                  "▶"
                ) : (
                  "▣"
                )}
              </div>
              <div className="entry-main">
                <div className="entry-title">{m.album || m.id.slice(0, 8) + "…"}</div>
                <div className="entry-sub">
                  {(m.original_size / 1024 / 1024).toFixed(2)} МБ · {new Date(m.created_at * 1000).toLocaleDateString()} · {m.kind}
                </div>
                {m.tags.length > 0 && (
                  <div className="row wrap gap">
                    {m.tags.map((t) => (
                      <span key={t} className="pill">
                        #{t}
                      </span>
                    ))}
                  </div>
                )}
                <div className="row gap wrap">
                  <input
                    value={draft.album}
                    onChange={(e) => setEditingLabels((prev) => ({ ...prev, [m.id]: { ...draft, album: e.target.value } }))}
                    placeholder="Альбом"
                    style={{ width: 110 }}
                  />
                  <input
                    value={draft.tags}
                    onChange={(e) => setEditingLabels((prev) => ({ ...prev, [m.id]: { ...draft, tags: e.target.value } }))}
                    placeholder="теги через запятую"
                    style={{ width: 130 }}
                  />
                  <button className="small" onClick={() => void saveLabels(m)}>
                    Сохранить метки
                  </button>
                </div>
              </div>
              <div className="row gap">
                <button className="small" onClick={() => void play(m.id)}>
                  {m.kind === "video" ? "Смотреть" : "Открыть поток"}
                </button>
                <button className="small danger" onClick={() => void removeItem(m)}>
                  Удалить
                </button>
              </div>
            </div>
          );
        })}
        {filteredItems.length === 0 && <div className="empty">{items.length === 0 ? "Медиа-сейф пуст." : "Нет медиа по выбранному фильтру."}</div>}
      </div>
    </div>
  );
}

// ===================== Устройства и синхронизация =====================

function DevicesPanel(props: { notify: (m: string) => void }) {
  const [path, setPath] = useState("");
  const [registry, setRegistry] = useState<PeerRegistryView | null>(null);
  const [decisions, setDecisions] = useState<TransportDecision[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [reach, setReach] = useState({ wifi: true, bluetooth: true, vpn: false, webdav: false, iroh: false });
  const [server, setServer] = useState<SyncServerInfo | null>(null);
  const [pairing, setPairing] = useState<PairingInfo | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string>("");
  const [serverPort, setServerPort] = useState("18443");
  const [vpnHost, setVpnHost] = useState("");
  const [davUrl, setDavUrl] = useState("");
  const [davUser, setDavUser] = useState("");
  const [davPass, setDavPass] = useState("");
  const [davOutcome, setDavOutcome] = useState("");
  const [btClientFp, setBtClientFp] = useState("");
  const [btInfo, setBtInfo] = useState<BtServerInfo | null>(null);
  const [btMac, setBtMac] = useState("");
  const [btOutcome, setBtOutcome] = useState("");
  const [backupDir, setBackupDir] = useState("");
  const [backupOutcome, setBackupOutcome] = useState("");
  const [adbSerial, setAdbSerial] = useState("");
  const [adbOutcome, setAdbOutcome] = useState("");
  const [watchFolder, setWatchFolder] = useState("");
  const [watchOutcome, setWatchOutcome] = useState("");
  const [irohInfo, setIrohInfo] = useState<IrohNodeInfo | null>(null);
  const [irohPeer, setIrohPeer] = useState("");
  const [irohOutcome, setIrohOutcome] = useState("");

  const load = async () => {
    setError(null);
    try {
      setRegistry(await api.peersLoad(path));
    } catch (e) {
      setError(String(e));
    }
  };
  const save = async () => {
    if (!registry) return;
    try {
      await api.peersSave(path, registry);
      props.notify("trusted_peers.json сохранён");
    } catch (e) {
      setError(String(e));
    }
  };
  const testPlan = async () => {
    try {
      setDecisions(await api.peersTestPlan(path, "vault.kdbx", reach.wifi, reach.bluetooth, reach.vpn, reach.webdav, reach.iroh));
    } catch (e) {
      setError(String(e));
    }
  };
  useEffect(() => {
    void (async () => {
      try {
        const def = await api.defaultPeersPath();
        setPath(def);
        setRegistry(await api.peersLoad(def));
        setServer(await api.syncServerStatus());
        setIrohInfo(await api.irohNodeInfo());
      } catch (e) {
        setError(String(e));
      }
    })();
  }, []);
  const startIroh = async () => {
    try {
      setIrohInfo(await api.irohNodeStart());
    } catch (e) {
      setIrohOutcome(`Ошибка iroh: ${String(e)}`);
    }
  };
  const stopIroh = async () => {
    try {
      await api.irohNodeStop();
      setIrohInfo(await api.irohNodeInfo());
    } catch (e) {
      setIrohOutcome(`Ошибка iroh: ${String(e)}`);
    }
  };
  const syncIroh = async () => {
    setIrohOutcome("P2P QUIC синхронизация…");
    try {
      setIrohOutcome(await api.irohSyncVault(irohPeer.trim()));
    } catch (e) {
      setIrohOutcome(`Ошибка: ${String(e)}`);
    }
  };
  const startServer = async () => {
    try {
      const info = await api.syncServerStart(Number(serverPort) || 18443);
      setServer(info);
      props.notify(`HTTPS/mTLS сервер запущен на порту ${info.port}`);
    } catch (e) {
      setError(String(e));
    }
  };
  const stopServer = async () => {
    try {
      await api.syncServerStop();
      setServer(null);
      setPairing(null);
      setQrDataUrl("");
      props.notify("Сервер синхронизации остановлен");
    } catch (e) {
      setError(String(e));
    }
  };
  const makeQr = async () => {
    try {
      const info = await api.syncPairingQr("vault", vpnHost.trim() || null);
      setPairing(info);
      const QR = (await import("qrcode")).default;
      setQrDataUrl(await QR.toDataURL(info.qr_json, { width: 280, margin: 1 }));
    } catch (e) {
      setError(String(e));
    }
  };
  const runDavVault = async () => {
    setDavOutcome("WebDAV sync…");
    try {
      const res = await api.webdavSyncVault(davUrl, davUser || undefined, davPass || undefined);
      setDavOutcome(JSON.stringify(res));
      props.notify("WebDAV KDBX синхронизирован");
    } catch (e) {
      setDavOutcome(`Ошибка: ${String(e)}`);
    }
  };
  const runDavMedia = async () => {
    setDavOutcome("WebDAV media sync…");
    try {
      const res = await api.webdavSyncMedia(davUrl, davUser || undefined, davPass || undefined);
      setDavOutcome(JSON.stringify(res));
    } catch (e) {
      setDavOutcome(`Ошибка: ${String(e)}`);
    }
  };
  const startBt = async () => {
    try {
      setBtInfo(await api.btServerStart(btClientFp.trim()));
      props.notify("Bluetooth RFCOMM-сервер запущен");
    } catch (e) {
      setBtOutcome(`Ошибка: ${String(e)}`);
    }
  };
  const btClient = async () => {
    setBtOutcome("Синхронизация по Bluetooth…");
    try {
      setBtOutcome(await api.btClientSync(btMac, btClientFp.trim()));
    } catch (e) {
      setBtOutcome(`Ошибка: ${String(e)}`);
    }
  };
  const backupNow = async () => {
    try {
      const r = await api.backupNow(backupDir);
      setBackupOutcome(
        `Копий KDBX: ${r.vault_copies_total}, медиа скопировано: ${r.media_files_copied} (${r.media_bytes_copied} Б), пропущено: ${r.media_files_skipped}${r.errors.length ? `, ошибки: ${r.errors.join("; ")}` : ""}`,
      );
    } catch (e) {
      setBackupOutcome(`Ошибка: ${String(e)}`);
    }
  };
  const adbReverse = async () => {
    try {
      setAdbOutcome(await api.adbReverseEnable(adbSerial.trim() || undefined) || "adb reverse выполнен");
    } catch (e) {
      setAdbOutcome(`Ошибка: ${String(e)}`);
    }
  };
  const pollWatcher = async () => {
    try {
      const changed = await api.fileWatcherPoll(watchFolder);
      setWatchOutcome(changed.length ? `Изменены: ${changed.join(", ")}` : "Изменений нет (базовая линия или актуально)");
    } catch (e) {
      setWatchOutcome(`Ошибка: ${String(e)}`);
    }
  };
  return (
    <div className="panel-inner">
      <h2>Доверенные устройства · Multi-Transport Sync</h2>
      <p className="hint">
        Реестр `trusted_peers.json`: неограниченное число телефонов/планшетов/ПК. Smart Transport Fallback: Wi‑Fi (mTLS, порт 18443, mDNS
        `_vaultcore._tcp.local.`) → Bluetooth RFCOMM (SPP UUID a7e3c901-…) → Мобильная сеть (VPN / WebDAV / P2P QUIC).
      </p>
      <h3>Локальный HTTPS/mTLS сервер (порт 18443) и mDNS</h3>
      <div className="row gap wrap">
        <input value={serverPort} onChange={(e) => setServerPort(e.target.value)} placeholder="18443" style={{ width: 90 }} />
        <button className="primary" onClick={() => void startServer()}>
          Запустить сервер
        </button>
        <button disabled={!server} onClick={() => void stopServer()}>
          Остановить
        </button>
        {server && <span className="pill">работает :{server.port}</span>}
      </div>
      {server && (
        <div className="hint">
          LAN: {server.lan_hosts.join(", ")} · mDNS: {server.mdns_service} · cert SHA-256: <code>{server.cert_sha256}</code>
        </div>
      )}
      <div className="row gap wrap">
        <input className="grow" value={vpnHost} onChange={(e) => setVpnHost(e.target.value)} placeholder="VPN/Tailscale адрес ПК (необязательно)" />
        <button disabled={!server} onClick={() => void makeQr()}>
          Создать QR-сопряжение (TTL 120 с)
        </button>
      </div>
      {pairing && (
        <div className="peer-card">
          <div className="row gap wrap">
            {qrDataUrl && <img src={qrDataUrl} alt="VaultCore pairing QR" width={220} height={220} />}
            <div className="hint" style={{ wordBreak: "break-all", flex: 1 }}>
              <div>
                pair_token: <code>{pairing.token}</code>
              </div>
              <div>JSON для ручного ввода на Android: {pairing.qr_json}</div>
            </div>
          </div>
        </div>
      )}

      <h3>WebDAV (мобильная сеть / асинхронно, при выключенном ПК)</h3>
      <div className="form-grid">
        <input value={davUrl} onChange={(e) => setDavUrl(e.target.value)} placeholder="https://dav.example.org/vaultcore/" />
        <input value={davUser} onChange={(e) => setDavUser(e.target.value)} placeholder="Логин WebDAV" />
        <input type="password" value={davPass} onChange={(e) => setDavPass(e.target.value)} placeholder="Пароль WebDAV" />
      </div>
      <div className="row gap wrap">
        <button onClick={() => void runDavVault()}>Синхронизировать KDBX</button>
        <button onClick={() => void runDavMedia()}>Синхронизировать Медиа-сейф</button>
      </div>
      {davOutcome && <div className="hint">{davOutcome}</div>}

      <h3>Bluetooth RFCOMM (SPP UUID a7e3c901-8b42-4d19-9f50-76a4b12e8c01)</h3>
      <div className="row gap wrap">
        <input className="grow" value={btClientFp} onChange={(e) => setBtClientFp(e.target.value)} placeholder="cert_sha256 спаренного телефона (64 hex)" />
        <button onClick={() => void startBt()}>Запустить BT-сервер</button>
      </div>
      <div className="row gap wrap">
        <input className="grow" value={btMac} onChange={(e) => setBtMac(e.target.value)} placeholder="MAC телефона для BT-клиента (AA:BB:CC:DD:EE:FF)" />
        <button onClick={() => void btClient()}>Синхронизировать по BT (клиент)</button>
      </div>
      {btInfo && (
        <div className="hint">
          RFCOMM канал: {btInfo.channel} · отпечаток ПК: <code>{btInfo.secret_fingerprint}</code>
        </div>
      )}
      {btOutcome && <div className="hint">{btOutcome}</div>}

      <h3>P2P QUIC NAT-traversal (iroh, v1.2+)</h3>
      <div className="row gap wrap">
        <button className="primary" onClick={() => void startIroh()}>
          Запустить iroh-узел
        </button>
        <button disabled={!irohInfo?.running} onClick={() => void stopIroh()}>
          Остановить
        </button>
        {irohInfo && (
          <span className="hint">
            {irohInfo.running ? "работает" : "остановлен"} · node_id: <code>{irohInfo.node_id}</code>
          </span>
        )}
      </div>
      <div className="row gap wrap">
        <input className="grow" value={irohPeer} onChange={(e) => setIrohPeer(e.target.value)} placeholder="iroh node_id пира (или node_id@ip:port)" />
        <button onClick={() => void syncIroh()}>Синхронизировать KDBX по iroh (QUIC)</button>
      </div>
      {irohOutcome && <div className="hint">{irohOutcome}</div>}

      <h3>Резервные каналы: USB adb reverse, Syncthing FileWatcher, холодный бэкап</h3>
      <div className="row gap wrap">
        <input className="grow" value={backupDir} onChange={(e) => setBackupDir(e.target.value)} placeholder="Каталог USB/OTG для бэкапа" />
        <button onClick={() => void backupNow()}>Холодный бэкап (KDBX + media)</button>
      </div>
      {backupOutcome && <div className="hint">{backupOutcome}</div>}
      <div className="row gap wrap">
        <input value={adbSerial} onChange={(e) => setAdbSerial(e.target.value)} placeholder="adb serial (опционально)" />
        <button onClick={() => void adbReverse()}>adb reverse tcp:18443</button>
        {adbOutcome && <span className="hint">{adbOutcome}</span>}
      </div>
      <div className="row gap wrap">
        <input className="grow" value={watchFolder} onChange={(e) => setWatchFolder(e.target.value)} placeholder="Папка Syncthing с *.kdbx" />
        <button onClick={() => void pollWatcher()}>Опросить FileWatcher</button>
      </div>
      {watchOutcome && <div className="hint">{watchOutcome}</div>}

      <h3>Реестр доверенных устройств (trusted_peers.json)</h3>
      <div className="row gap wrap">
        <input className="grow" value={path} onChange={(e) => setPath(e.target.value)} />
        <button onClick={() => void load()}>Загрузить реестр</button>
        <button className="primary" disabled={!registry} onClick={() => void save()}>
          Сохранить
        </button>
      </div>
      {error && <div className="error">{error}</div>}
      {registry && (
        <>
          <div className="row gap wrap">
            <button className={registry.sync_mode === "all" ? "chip active" : "chip"} onClick={() => setRegistry({ ...registry, sync_mode: "all" })}>
              Синхронизировать со всеми устройствами
            </button>
            <button className={registry.sync_mode === "selected" ? "chip active" : "chip"} onClick={() => setRegistry({ ...registry, sync_mode: "selected" })}>
              Выбрать конкретные устройства
            </button>
          </div>
          <h3>Политика мобильного трафика</h3>
          <div className="form-grid">
            {(
              [
                ["allow_kdbx_over_cellular", "Пароли (KDBX) по мобильной сети"],
                ["allow_media_over_cellular", "Медиа-сейф по мобильной сети (по умолчанию ВЫКЛ)"],
                ["allow_media_over_bluetooth", "Медиа-сейф по Bluetooth (по умолчанию ВЫКЛ)"],
              ] as const
            ).map(([k, label]) => (
              <label key={k} className="checkbox">
                <input
                  type="checkbox"
                  checked={registry.mobile_data_policy[k]}
                  onChange={(e) => setRegistry({ ...registry, mobile_data_policy: { ...registry.mobile_data_policy, [k]: e.target.checked } })}
                />{" "}
                {label}
              </label>
            ))}
          </div>
          <h3>Устройства ({registry.peers.length})</h3>
          {registry.peers.map((p, idx) => (
            <div key={p.device_id} className="peer-card">
              <label className="checkbox">
                <input
                  type="checkbox"
                  checked={p.selected}
                  disabled={registry.sync_mode === "all"}
                  onChange={(e) => {
                    const peers = [...registry.peers];
                    peers[idx] = { ...p, selected: e.target.checked };
                    setRegistry({ ...registry, peers });
                  }}
                />
                <strong>{p.device_name}</strong> <span className="pill">{p.platform}</span>
              </label>
              <div className="hint">
                LAN: {p.transports.lan_hosts.join(", ") || "—"}:{p.transports.lan_port} · BT: {p.transports.bt_mac ?? "—"} · VPN: {p.transports.vpn_host ?? "—"}
              </div>
              <label className="checkbox">
                <input
                  type="checkbox"
                  checked={p.sync_media}
                  onChange={(e) => {
                    const peers = [...registry.peers];
                    peers[idx] = { ...p, sync_media: e.target.checked };
                    setRegistry({ ...registry, peers });
                  }}
                />{" "}
                Синхронизировать Медиа-сейф
              </label>
              <label>
                Базы (имена через запятую; пусто = все)
                <input
                  value={p.sync_vaults.join(", ")}
                  onChange={(e) => {
                    const peers = [...registry.peers];
                    peers[idx] = {
                      ...p,
                      sync_vaults: e.target.value
                        .split(",")
                        .map((s) => s.trim())
                        .filter(Boolean),
                    };
                    setRegistry({ ...registry, peers });
                  }}
                  placeholder="vault.kdbx, work.kdbx"
                />
              </label>
            </div>
          ))}
          {registry.peers.length === 0 && <div className="hint">Реестр пуст. Сопрягите устройство по QR (TTL 120 c) — запись появится здесь.</div>}
          <h3>Проверка каналов (Smart Fallback)</h3>
          <div className="row gap wrap">
            {(["wifi", "bluetooth", "vpn", "webdav", "iroh"] as const).map((k) => (
              <label key={k} className="checkbox">
                <input type="checkbox" checked={reach[k]} onChange={(e) => setReach({ ...reach, [k]: e.target.checked })} /> {k}
              </label>
            ))}
            <button onClick={() => void testPlan()}>Рассчитать план</button>
          </div>
          {decisions.map((d) => (
            <div key={d.device_id} className="audit-row">
              <strong>{d.device_id}</strong>: KDBX → {d.transport ?? d.error ?? "—"}; медиа → {d.media_transport ?? "недоступно (нужно подтверждение/другой канал)"}
            </div>
          ))}
        </>
      )}
    </div>
  );
}

// ===================== Настройки =====================

function SettingsPanel(props: {
  notify: (m: string) => void;
  theme: Theme;
  setTheme: (t: Theme) => void;
  autoLockMinutes: number;
  setAutoLockMinutes: (n: number) => void;
  clipboardSeconds: number;
  setClipboardSeconds: (n: number) => void;
  quickAvailable: boolean;
  faviconsEnabled: boolean;
  setFaviconsEnabled: (v: boolean) => void;
  savedVaults: string[];
  onForgetVault: (p: string) => void;
  onEnableQuickUnlock: () => void;
  onDisableQuickUnlock: () => void;
  info: VaultInfo | null;
  vaultPath: string;
  lockPaused: boolean;
  setLockPaused: (p: boolean) => void;
}) {
  const [decoyPass, setDecoyPass] = useState("");
  const [decoyStatus, setDecoyStatus] = useState("");
  const [isDecoy, setIsDecoy] = useState(false);
  const [updateObj, setUpdateObj] = useState<Awaited<ReturnType<typeof checkUpdate>>>(null);
  const [updateStatus, setUpdateStatus] = useState("");
  const [updateBusy, setUpdateBusy] = useState(false);
  const [shamirSecret, setShamirSecret] = useState("");
  const [shares, setShares] = useState<string[]>([]);
  const [shareQr, setShareQr] = useState<string[]>([]);
  const [combineInput, setCombineInput] = useState("");
  const [combineResult, setCombineResult] = useState("");
  const [screenshotPaused, setScreenshotPaused] = useState(false);
  const [shareSecret, setShareSecret] = useState("");
  const [shareTtl, setShareTtl] = useState(3600);
  const [shareToken, setShareToken] = useState("");
  const [shareTokenQr, setShareTokenQr] = useState("");
  const [shareOpenToken, setShareOpenToken] = useState("");
  const [shareOpenResult, setShareOpenResult] = useState("");
  const [kitPath, setKitPath] = useState("");
  const [kitRecovery, setKitRecovery] = useState("");
  const [kitNotes, setKitNotes] = useState("");
  const [kitStatus, setKitStatus] = useState("");
  const [ykOtp, setYkOtp] = useState("");
  const [ykKey, setYkKey] = useState("");
  const [ykResult, setYkResult] = useState("");
  const [agents, setAgents] = useState<Awaited<ReturnType<typeof api.agentsStatus>> | null>(null);
  const [agentsMsg, setAgentsMsg] = useState("");

  useEffect(() => {
    api
      .agentsStatus()
      .then(setAgents)
      .catch((e) => setAgentsMsg(`Ошибка статуса агентов: ${String(e)}`));
  }, []);

  const refreshAgents = async () => {
    try {
      setAgents(await api.agentsStatus());
    } catch (e) {
      setAgentsMsg(`Ошибка статуса агентов: ${String(e)}`);
    }
  };

  const startAgents = async () => {
    try {
      setAgents(await api.agentsStart());
      setAgentsMsg("Агенты запущены");
    } catch (e) {
      setAgentsMsg(`Ошибка запуска агентов: ${String(e)}`);
    }
  };

  const stopAgents = async () => {
    try {
      setAgents(await api.agentsStop());
      setAgentsMsg("Агенты остановлены");
    } catch (e) {
      setAgentsMsg(`Ошибка остановки агентов: ${String(e)}`);
    }
  };

  const createShareOnce = async () => {
    try {
      const token = await api.shareOnceCreate(shareSecret, Math.max(10, Number(shareTtl) || 3600), Math.floor(Date.now() / 1000));
      setShareToken(token);
      setShareTokenQr(await QRCode.toDataURL(token, { width: 240, margin: 1 }));
      setShareSecret("");
    } catch (e) {
      setShareOpenResult(`Ошибка Share Once: ${String(e)}`);
    }
  };

  const openShareOnce = async () => {
    try {
      const secret = await api.shareOnceOpen(shareOpenToken.trim(), Math.floor(Date.now() / 1000));
      setShareOpenResult(`Секрет: ${secret}`);
      setShareOpenToken("");
    } catch (e) {
      setShareOpenResult(`Ошибка открытия: ${String(e)}`);
    }
  };

  const buildEmergencyKit = async () => {
    try {
      const dest = kitPath.trim();
      if (!dest) {
        setKitStatus("Укажите путь для PDF, например C:\\Users\\me\\Documents\\VaultCore-EmergencyKit.pdf");
        return;
      }
      const shares = kitRecovery.trim() ? await api.shamirSplit(kitRecovery.trim()) : [];
      const out = await api.exportEmergencyKit(dest, shares, kitNotes);
      setKitStatus(`Emergency Kit PDF создан: ${out}${shares.length ? " (включены 3 доли Шамира)" : ""}`);
      setKitRecovery("");
    } catch (e) {
      setKitStatus(`Ошибка Emergency Kit: ${String(e)}`);
    }
  };

  const parseYubikey = async () => {
    try {
      setYkResult(JSON.stringify(await api.yubikeyParse(ykOtp.trim()), null, 2));
    } catch (e) {
      setYkResult(`Ошибка YubiKey: ${String(e)}`);
    }
  };

  const decryptYubikey = async () => {
    try {
      setYkResult(JSON.stringify(await api.yubikeyDecrypt(ykOtp.trim(), ykKey.trim()), null, 2));
    } catch (e) {
      setYkResult(`Ошибка YubiKey: ${String(e)}`);
    }
  };

  const checkUpdates = async () => {
    setUpdateBusy(true);
    setUpdateStatus("Проверка обновлений…");
    try {
      const upd = await checkUpdate();
      setUpdateObj(upd);
      setUpdateStatus(upd ? `Доступна версия ${upd.version}${upd.body ? `: ${upd.body}` : ""}` : "У вас последняя версия");
    } catch (e) {
      setUpdateStatus(`Ошибка проверки: ${String(e)}`);
    } finally {
      setUpdateBusy(false);
    }
  };

  const installUpdate = async () => {
    if (!updateObj) return;
    setUpdateBusy(true);
    try {
      const backup = await api.backupVaultBeforeUpdate();
      setUpdateStatus(`Бэкап vault.kdbx: ${backup}. Загрузка обновления…`);
      await updateObj.downloadAndInstall((event) => {
        if (event.event === "Started") {
          setUpdateStatus(`Загрузка обновления (${event.data.contentLength ?? "?"} Б)…`);
        } else if (event.event === "Progress") {
          setUpdateStatus(`Загружено ${event.data.chunkLength} Б…`);
        } else if (event.event === "Finished") {
          setUpdateStatus("Установка и перезапуск…");
        }
      });
      await relaunch();
    } catch (e) {
      setUpdateStatus(`Ошибка обновления: ${String(e)}`);
      setUpdateBusy(false);
    }
  };

  const splitShamir = async () => {
    try {
      const res = await api.shamirSplit(shamirSecret);
      setShares(res);
      setShareQr(await Promise.all(res.map((s) => QRCode.toDataURL(s, { width: 220, margin: 1 }))));
    } catch (e) {
      setCombineResult(`Ошибка Шамира: ${String(e)}`);
    }
  };

  const combineShamir = async () => {
    const list = combineInput
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    try {
      setCombineResult(await api.shamirCombine(list));
    } catch (e) {
      setCombineResult(`Ошибка восстановления: ${String(e)}`);
    }
  };

  const pauseForScreenshot = () => {
    setScreenshotPaused(true);
    props.setLockPaused(true);
    window.setTimeout(() => {
      setScreenshotPaused(false);
      props.setLockPaused(false);
    }, 30_000);
  };
  useEffect(() => {
    void api
      .vaultIsDecoy()
      .then(setIsDecoy)
      .catch(() => setIsDecoy(false));
  }, []);
  const createDecoy = async () => {
    if (!decoyPass) return;
    try {
      const p = await api.vaultCreateDecoy(decoyPass);
      setDecoyStatus(`Ложная база создана: ${p}`);
      setDecoyPass("");
    } catch (e) {
      setDecoyStatus(`Ошибка: ${String(e)}`);
    }
  };
  const removeDecoy = async () => {
    try {
      const removed = await api.vaultRemoveDecoy();
      setDecoyStatus(removed ? "Ложная база удалена" : "Ложной базы нет");
    } catch (e) {
      setDecoyStatus(`Ошибка: ${String(e)}`);
    }
  };
  return (
    <div className="panel-inner">
      <h2>Настройки</h2>
      <h3>Оформление</h3>
      <div className="row gap">
        {(["light", "dark", "amoled"] as Theme[]).map((t) => (
          <button key={t} className={props.theme === t ? "chip active" : "chip"} onClick={() => props.setTheme(t)}>
            {t === "light" ? "Светлая (Fluent)" : t === "dark" ? "Тёмная" : "AMOLED (чёрная)"}
          </button>
        ))}
      </div>
      <h3>Безопасность</h3>
      <div className="form-grid">
        <label>
          Автоблокировка при бездействии: {props.autoLockMinutes} мин
          <input type="range" min={1} max={30} value={props.autoLockMinutes} onChange={(e) => props.setAutoLockMinutes(Number(e.target.value))} />
        </label>
        <label>
          Очистка буфера обмена: {props.clipboardSeconds} с
          <input type="range" min={10} max={60} value={props.clipboardSeconds} onChange={(e) => props.setClipboardSeconds(Number(e.target.value))} />
        </label>
        <label className="checkbox">
          <input type="checkbox" checked={props.lockPaused} onChange={(e) => props.setLockPaused(e.target.checked)} /> Пауза автоблокировки (видео / импорт / синхронизация)
        </label>
      </div>
      <h3>Duress Password (ложная база + изолированный media-decoy)</h3>
      {isDecoy && (
        <p className="hint" style={{ color: "var(--danger, #ff6b81)" }}>
          Сейчас открыта ложная (Duress) база: реальный media-vault/ полностью скрыт.
        </p>
      )}
      <p className="hint">
        Ввод пароля ложной базы на экране разблокировки открывает пустую ложную KDBX и отдельный каталог `media-decoy`, не раскрывая реальный
        `media-vault/`.
      </p>
      <div className="row gap wrap">
        <input type="password" value={decoyPass} onChange={(e) => setDecoyPass(e.target.value)} placeholder="Пароль ложной базы" />
        <button disabled={!decoyPass} onClick={() => void createDecoy()}>
          Создать/пересоздать ложную базу
        </button>
        <button className="danger" onClick={() => void removeDecoy()}>
          Удалить ложную базу
        </button>
      </div>
      {decoyStatus && <div className="hint">{decoyStatus}</div>}
      <h3>Windows Hello Quick Unlock (DPAPI)</h3>
      <p className="hint">
        Мастер-ключ шифруется через DPAPI (привязка к учётной записи Windows) и сохраняется в `%LOCALAPPDATA%\VaultCore\quick-unlock.dat`. Для
        включения: выйдите в экран блокировки, введите мастер-пароль и нажмите кнопку ниже (или используйте «Быстрый вход»).
      </p>
      <div className="row gap">
        {props.quickAvailable ? (
          <button className="danger" onClick={props.onDisableQuickUnlock}>
            Отключить Quick Unlock
          </button>
        ) : (
          <button onClick={props.onEnableQuickUnlock}>Включить Quick Unlock</button>
        )}
      </div>
      <h3>Автообновление (Tauri Updater + GitHub Releases latest.json)</h3>
      <p className="hint">
        Проверка подписи Ed25519 по публичному ключу из RELEASING_SECRETS.md, SHA-256 и обязательный бэкап `vault.kdbx` перед установкой.
      </p>
      <div className="row gap wrap">
        <button disabled={updateBusy} onClick={() => void checkUpdates()}>
          {updateBusy ? "Обновление…" : "Проверить обновления"}
        </button>
        {updateObj && (
          <button className="primary" disabled={updateBusy} onClick={() => void installUpdate()}>
            Скачать и установить {updateObj.version}
          </button>
        )}
      </div>
      {updateStatus && <div className="hint">{updateStatus}</div>}

      <h3>Схема Шамира 2-из-3 (QR-доли восстановления)</h3>
      <p className="hint">
        Секрет делится на 3 доли (порог 2) над GF(256). Любые 2 QR-доли восстанавливают секрет; одна доля бесполезна. Доли не сохраняются на диск.
      </p>
      <div className="row gap wrap">
        <input className="grow" type="password" value={shamirSecret} onChange={(e) => setShamirSecret(e.target.value)} placeholder="Секрет восстановления (например, резервная фраза)" />
        <button disabled={!shamirSecret} onClick={() => void splitShamir()}>
          Разделить на 3 доли
        </button>
      </div>
      {shares.length > 0 && (
        <>
          <div className="row gap wrap">
            {shareQr.map((url, i) => (
              <div key={i} className="peer-card" style={{ textAlign: "center" }}>
                <img src={url} alt={`Доля ${i + 1}`} width={180} height={180} />
                <div className="hint">Доля {i + 1}</div>
                <code style={{ fontSize: 10, wordBreak: "break-all" }}>{shares[i]}</code>
              </div>
            ))}
          </div>
          <textarea rows={3} value={shares.join("\n")} readOnly />
        </>
      )}
      <textarea rows={2} value={combineInput} onChange={(e) => setCombineInput(e.target.value)} placeholder="Вставьте 2 доли (каждая с новой строки) для восстановления" />
      <div className="row gap">
        <button disabled={!combineInput.trim()} onClick={() => void combineShamir()}>
          Восстановить секрет
        </button>
        {combineResult && <code>{combineResult}</code>}
      </div>

      <h3>Анти-захват экрана и Auto-Type</h3>
      <p className="hint">
        `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` применяется при открытии хранилища. Умный буфер: `ExcludeClipboardContentFromMonitorProcessing` + очистка через{" "}
        {props.clipboardSeconds} с. Глобальные клавиши: `Ctrl+Shift+Space` — быстрый поиск, `Ctrl+Shift+A` — Auto-Type в активное окно.
      </p>
      <div className="row gap wrap">
        <button onClick={pauseForScreenshot}>{screenshotPaused ? "Пауза скриншота активна (30 с)" : "Пауза скриншота 30 с"}</button>
      </div>
      <h3>Share Once (одноразовый секрет)</h3>
      <p className="hint">
        Секрет шифруется XChaCha20-Poly1305 случайным ключом внутри токена; получатель может открыть токен один раз (журнал использованных id в
        каталоге хранилища), срок действия ограничен TTL.
      </p>
      <div className="row gap wrap">
        <input className="grow" value={shareSecret} onChange={(e) => setShareSecret(e.target.value)} placeholder="Секрет для одноразовой передачи" />
        <label>
          TTL, сек
          <input type="number" min={10} value={shareTtl} onChange={(e) => setShareTtl(Number(e.target.value))} style={{ width: 100 }} />
        </label>
        <button disabled={!shareSecret} onClick={() => void createShareOnce()}>
          Создать Share Once
        </button>
      </div>
      {shareToken && (
        <>
          <div className="row gap wrap">
            {shareTokenQr && <img src={shareTokenQr} alt="QR Share Once" width={180} height={180} />}
            <div className="hint" style={{ wordBreak: "break-all", flex: 1 }}>
              <code>{shareToken}</code>
              <div className="row gap">
                <button className="small" onClick={() => { navigator.clipboard?.writeText(shareToken).catch(() => undefined); props.notify("Токен скопирован"); }}>
                  Копировать токен
                </button>
              </div>
            </div>
          </div>
        </>
      )}
      <div className="row gap wrap">
        <input className="grow" value={shareOpenToken} onChange={(e) => setShareOpenToken(e.target.value)} placeholder="Вставьте токен vcso1.… для однократного открытия" />
        <button disabled={!shareOpenToken.trim()} onClick={() => void openShareOnce()}>
          Открыть Share Once
        </button>
      </div>
      {shareOpenResult && <div className="hint">{shareOpenResult}</div>}

      <h3>Emergency Kit PDF</h3>
      <p className="hint">
        Создаёт PDF-инструкцию восстановления доступа с параметрами KDBX и (опционально) 3 долями Шамира 2-из-3. Файл создаётся локально (шрифты
        Windows), без передачи данных в сеть.
      </p>
      <div className="row gap wrap">
        <input className="grow" value={kitPath} onChange={(e) => setKitPath(e.target.value)} placeholder="C:\\Users\\me\\Documents\\VaultCore-EmergencyKit.pdf" />
        <input value={kitRecovery} onChange={(e) => setKitRecovery(e.target.value)} type="password" placeholder="Секрет восстановления (опционально, для долей Шамира)" />
        <input value={kitNotes} onChange={(e) => setKitNotes(e.target.value)} placeholder="Заметки владельца (опционально)" />
        <button onClick={() => void buildEmergencyKit()}>Создать Emergency Kit PDF</button>
      </div>
      {kitStatus && <div className="hint">{kitStatus}</div>}

      <h3>NFC / YubiKey OTP и HMAC-SHA1</h3>
      <p className="hint">
        Проверка YubiKey OTP (44 modhex-символа, в т.ч. считанного через NFC) с AES-128-ECB расшифровкой и CRC-16. Для аппаратного HMAC-SHA1
        challenge-response нужен физический YubiKey; доступна проверка HMAC-SHA1 по известному секрету через CLI/FFI.
      </p>
      <div className="row gap wrap">
        <input className="grow" value={ykOtp} onChange={(e) => setYkOtp(e.target.value)} placeholder="YubiKey OTP (44 modhex-символа)" />
        <input value={ykKey} onChange={(e) => setYkKey(e.target.value)} placeholder="AES-128 ключ (32 hex, опционально)" />
        <button disabled={!ykOtp.trim()} onClick={() => void parseYubikey()}>
          Разобрать OTP
        </button>
        <button disabled={!ykOtp.trim() || ykKey.trim().length !== 32} onClick={() => void decryptYubikey()}>
          Расшифровать и проверить
        </button>
      </div>
      {ykResult && <pre className="notes" style={{ maxHeight: 180 }}>{ykResult}</pre>}

      <h3>Локальные SSH- и GPG-агенты</h3>
      <p className="hint">
        SSH-агент слушает named pipe (по умолчанию \\.\pipe\openssh-ssh-agent, при занятости — \\.\pipe\vaultcore-ssh-agent) и отдаёт ключи из
        записей ssh_key. GPG-агент отвечает по Assuan на \\.\pipe\vaultcore-gpg-agent (RSA/Ed25519, PKSIGN/PKDECRYPT, keygrip как в libgcrypt).
        Ключи читаются из открытого хранилища; после блокировки агенты ключей не видят.
      </p>
      <div className="row gap wrap">
        <button onClick={() => void startAgents()} disabled={agents?.running}>
          Запустить агентов
        </button>
        <button onClick={() => void stopAgents()} disabled={!agents?.running}>
          Остановить агентов
        </button>
        <button onClick={() => void refreshAgents()}>Обновить статус</button>
        {agents && <span className="pill">{agents.running ? "работают" : "остановлены"}</span>}
      </div>
      {agents?.sshPipe && <div className="hint">SSH pipe: {agents.sshPipe}</div>}
      {agents?.gpgPipe && <div className="hint">GPG pipe: {agents.gpgPipe}</div>}
      {agents && (
        <div className="hint">
          SSH-ключей: {agents.sshKeys.length}
          {agents.sshKeys.length > 0
            ? ` (${agents.sshKeys.map((k) => `${k.comment || "без имени"} · ${k.algorithm} · ${k.detail}`).join("; ")})`
            : ""}
          <br />
          GPG-ключей: {agents.gpgKeys.length}
          {agents.gpgKeys.length > 0
            ? ` (${agents.gpgKeys.map((k) => `${k.comment || "без имени"} · ${k.algorithm} · ${k.detail}`).join("; ")})`
            : ""}
        </div>
      )}
      {agentsMsg && <div className="hint">{agentsMsg}</div>}

      <h3>Multi-Vault и фавиконки</h3>
      <label className="checkbox">
        <input type="checkbox" checked={props.faviconsEnabled} onChange={(e) => props.setFaviconsEnabled(e.target.checked)} /> Загружать фавиконки
        сайтов напрямую из домена записи (локальный кэш в памяти, без сторонних сервисов)
      </label>
      {props.savedVaults.length > 0 && (
        <div className="row gap wrap">
          {props.savedVaults.map((p) => (
            <span key={p} className="pill" title={p}>
              {p.split(/[\\/]/).pop()}{" "}
              <button className="small" onClick={() => props.onForgetVault(p)} title="Убрать из списка быстрых хранилищ">
                ×
              </button>
            </span>
          ))}
        </div>
      )}

      <h3>О хранилище</h3>
      {props.info && (
        <>
          <div className="hint">
            Файл: {props.vaultPath} · формат: {props.info.version} · шифр: {props.info.cipher} · KDF: {props.info.kdf} · записей: {props.info.entry_count} · групп:{" "}
            {props.info.group_count} · томбстонов: {props.info.deleted_count} · размер: {props.info.size_bytes} Б
          </div>
          {props.info.size_bytes > KDBX_SIZE_WARNING_BYTES && (
            <div className="hint warn-text">
              Размер базы превышает 25 МБ — перенесите тяжёлые файлы из вложений в Медиа-сейф.
            </div>
          )}
        </>
      )}
    </div>
  );
}
