import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api } from "./api";
import type {
  AuditReport,
  BtServerInfo,
  EntryPayload,
  EntryView,
  GroupView,
  ImportSummary,
  IrohNodeInfo,
  MediaItem,
  OcrCandidate,
  PairingInfo,
  PeerRegistryView,
  Section,
  StorageStats,
  SyncServerInfo,
  Theme,
  TransportDecision,
  VaultInfo,
} from "./types";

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

  const afterUnlock = useCallback(
    async (p: string, pw: string) => {
      setInfo(await api.vaultOpen(p, pw));
      localStorage.setItem("vc.path", p);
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
    [notify, refresh],
  );

  const handleOpen = async () => {
    setError(null);
    setBusy(true);
    try {
      await afterUnlock(vaultPath, password);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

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
            <button className="primary" disabled={busy || !password} onClick={() => void handleOpen()}>
              Открыть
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
            className="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Поиск: название, логин, домен… (исправляется раскладка RU/EN)"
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
                  <span className="entry-icon">{e.favorite ? "★" : e.entry_type === "card" ? "▭" : e.entry_type === "wifi" ? "≈" : e.entry_type === "note" ? "✎" : "●"}</span>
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
                  onCopy={copyValue}
                  onLargeType={setLargeType}
                  onToggleFavorite={() => void toggleFavorite(selected)}
                  onEdit={() => setEditing({ uuid: selected.uuid, payload: payloadFromEntry(selected) })}
                  onDelete={() => void removeEntry(selected.uuid)}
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
  onCopy: (label: string, value: string) => void;
  onLargeType: (v: string) => void;
  onToggleFavorite: () => void;
  onEdit: () => void;
  onDelete: () => void;
}) {
  const { entry, totp, onCopy, onLargeType } = props;
  const [revealed, setRevealed] = useState(false);
  const standard = new Set(["Title", "UserName", "Password", "URL", "Notes", "otp", "VaultCore.Type", "VaultCore.Pinned"]);
  const extraFields = Object.entries(entry.fields).filter(([k]) => !standard.has(k));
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
          <button onClick={props.onToggleFavorite}>{entry.favorite ? "★ В избранном" : "☆ В избранное"}</button>
          <button onClick={props.onEdit}>Редактировать</button>
          <button className="danger" onClick={props.onDelete}>
            Удалить
          </button>
        </div>
      </div>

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
        <FieldRow label="URL" value={entry.url} onCopy={() => onCopy("URL", entry.url)} />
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
  const set = (patch: Partial<EntryPayload>) => onChange({ ...payload, ...patch });
  const hints = EXTRA_FIELD_HINTS[payload.entry_type] ?? [];
  const setExtra = (key: string, value: string) => set({ extra: { ...payload.extra, [key]: value } });
  return (
    <div className="modal-backdrop">
      <div className="modal">
        <h3>{props.uuid ? "Редактировать запись" : "Новая запись"}</h3>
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
  useEffect(() => {
    api.auditVault().then(setReport).catch((e) => setError(String(e)));
  }, [props.entries]);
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
              <div className="hint">Проверено логинов: {report.total_login_entries}. Данные не покидают устройство.</div>
            </div>
          </div>
          <AuditList title="Слабые пароли" items={report.weak.map((f) => ({ ...f, reason: f.reason }))} />
          <AuditList title="Устаревшие (> 1 года)" items={report.old} />
          <h3>Повторно используемые пароли: {report.reused.length}</h3>
          {report.reused.map((r) => (
            <div key={r.fingerprint} className="audit-row">
              <strong>{r.count}×</strong> {r.entries.join(", ")} <span className="hint">({r.fingerprint})</span>
            </div>
          ))}
          {report.weak.length === 0 && report.reused.length === 0 && report.old.length === 0 && <div className="empty">Проблем не найдено 🎉</div>}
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
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [imageBusy, setImageBusy] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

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

  const handleImage = async (file: File) => {
    setImageBusy(true);
    setError(null);
    try {
      const buf = await file.arrayBuffer();
      const bytes = new Uint8Array(buf);
      let binary = "";
      for (let i = 0; i < bytes.length; i += 0x8000) {
        binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
      }
      const res = await api.ocrImage(btoa(binary));
      setText(res.text);
      setCandidates(res.candidates);
      if (res.candidates.length === 0) props.notify("Текст распознан, но реквизиты не найдены — можно поправить текст вручную");
    } catch (e) {
      setError(String(e));
    } finally {
      setImageBusy(false);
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
        {imageBusy ? "Распознавание…" : "Перетащите изображение, вставьте Ctrl+V или"}
        <button className="small" onClick={() => fileRef.current?.click()}>
          выбрать файл
        </button>
        <input ref={fileRef} type="file" accept="image/*" hidden onChange={(e) => e.target.files?.[0] && void handleImage(e.target.files[0])} />
      </div>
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
  const [stats, setStats] = useState<StorageStats | null>(null);
  const [importPath, setImportPath] = useState("");
  const [kind, setKind] = useState("video");
  const [streamUrl, setStreamUrl] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const refresh = async () => {
    setItems(await api.mediaList());
    setStats(await api.mediaStats());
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
      await api.mediaImport(importPath.trim(), kind);
      setImportPath("");
      await refresh();
      props.notify("Файл зашифрован в .vcm");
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
          <option value="video">Видео</option>
          <option value="photo">Фото</option>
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
        {items.map((m) => (
          <div key={m.id} className="media-card">
            <div className="media-thumb">{m.kind === "video" ? "▶" : "▣"}</div>
            <div className="entry-main">
              <div className="entry-title">{m.id.slice(0, 8)}…</div>
              <div className="entry-sub">
                {(m.original_size / 1024 / 1024).toFixed(2)} МБ · {new Date(m.created_at * 1000).toLocaleDateString()}
              </div>
            </div>
            <button className="small" onClick={() => void play(m.id)}>
              Смотреть
            </button>
          </div>
        ))}
        {items.length === 0 && <div className="empty">Медиа-сейф пуст.</div>}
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
  theme: Theme;
  setTheme: (t: Theme) => void;
  autoLockMinutes: number;
  setAutoLockMinutes: (n: number) => void;
  clipboardSeconds: number;
  setClipboardSeconds: (n: number) => void;
  quickAvailable: boolean;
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
      <h3>Анти-захват экрана</h3>
      <p className="hint">`SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` применяется при открытии хранилища. Умный буфер: `ExcludeClipboardContentFromMonitorProcessing` + очистка через {props.clipboardSeconds} с.</p>
      <h3>О хранилище</h3>
      {props.info && (
        <div className="hint">
          Файл: {props.vaultPath} · формат: {props.info.version} · шифр: {props.info.cipher} · KDF: {props.info.kdf} · записей: {props.info.entry_count} · групп:{" "}
          {props.info.group_count} · томбстонов: {props.info.deleted_count} · размер: {props.info.size_bytes} Б
        </div>
      )}
      <p className="hint">Автообновление: Tauri Updater → GitHub Releases `latest.json` (публичный ключ из RELEASING_SECRETS.md), бэкап `vault.kdbx` перед установкой.</p>
    </div>
  );
}
