package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTwentyNineBrowsers(t *testing.T) {
	if len(AllBrowsers) != 29 {
		t.Fatalf("expected 29 browsers, got %d", len(AllBrowsers))
	}
	seen := map[string]bool{}
	chromium, gecko := 0, 0
	for _, b := range AllBrowsers {
		if b.Name == "" || len(b.Paths) == 0 {
			t.Fatalf("invalid browser definition: %+v", b)
		}
		if seen[b.Name] {
			t.Fatalf("duplicate browser: %s", b.Name)
		}
		seen[b.Name] = true
		switch b.Family {
		case FamilyChromium:
			chromium++
		case FamilyGecko:
			gecko++
		default:
			t.Fatalf("unknown family %q for %s", b.Family, b.Name)
		}
	}
	if chromium == 0 || gecko == 0 {
		t.Fatalf("expected both families, got chromium=%d gecko=%d", chromium, gecko)
	}
}

func TestETLDPlusOne(t *testing.T) {
	cases := map[string]string{
		"https://www.example.com/login":      "example.com",
		"https://accounts.example.co.uk/a":   "example.co.uk",
		"http://sub.user.github.io/repo":     "user.github.io",
		"https://example.com":                "example.com",
		"https://a.b.c.example.org/path?x=1": "example.org",
		"not a url":                          "",
	}
	for in, want := range cases {
		if got := eTLDPlusOne(in); got != want {
			t.Errorf("eTLDPlusOne(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestChromeTime(t *testing.T) {
	// 13300000000000000 (100ns since 1601) → 2022-06-18T04:26:40Z.
	if got := chromeTime(13300000000000000); got != 1655526400 {
		t.Errorf("chromeTime = %d, want 1655526400", got)
	}
	if chromeTime(0) != 0 || chromeTime(-5) != 0 {
		t.Error("non-positive chrome time must map to 0")
	}
}

func sealV10GCM(t *testing.T, key, plain []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{0x01}, 12)
	ct := gcm.Seal(nil, nonce, plain, nil)
	blob := append([]byte("v10"), nonce...)
	return append(blob, ct...)
}

func TestDecryptChromiumV10AESGCM(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	// Пароли Chromium Login Data не содержат SHA-256(host_key) — это только для cookies.
	blob := sealV10GCM(t, key, []byte("S3cret-Pass!"))
	pw, status, err := decryptChromiumPassword(blob, key)
	if err != nil || status != "decrypted" || pw != "S3cret-Pass!" {
		t.Fatalf("v10 decrypt: pw=%q status=%q err=%v", pw, status, err)
	}
	// Неверный ключ → ошибка, без паники.
	if _, _, err := decryptChromiumPassword(blob, bytes.Repeat([]byte{0x43}, 32)); err == nil {
		t.Error("expected error with wrong key")
	}
	// Обрезанный blob.
	if _, _, err := decryptChromiumPassword([]byte("v10short"), key); err == nil {
		t.Error("expected error with truncated blob")
	}
}

func TestV20AppBoundDecryptAndConfig(t *testing.T) {
	// v20 — обычный AES-256-GCM с App-Bound ключом, без host-hash префикса.
	key := bytes.Repeat([]byte{0x55}, 32)
	blob := sealV10GCM(t, key, []byte("V20-Secret!"))
	blob[1] = '2' // "v10" → "v20"
	pw, err := decryptChromiumV20(blob, key)
	if err != nil || pw != "V20-Secret!" {
		t.Fatalf("v20 decrypt: pw=%q err=%v", pw, err)
	}
	if _, err := decryptChromiumV20(blob, bytes.Repeat([]byte{0x56}, 32)); err == nil {
		t.Error("expected error with wrong v20 key")
	}
	// v20 в legacy-функции не расшифровывается молча.
	if _, status, err := decryptChromiumPassword(blob, key); status != "skipped_app_bound" || err == nil {
		t.Fatalf("expected skipped_app_bound, got status=%q err=%v", status, err)
	}

	// Конфигурация IElevator для поддерживаемых браузеров.
	if cfg, ok := abeConfigForBrowser("Google Chrome"); !ok || cfg.Slot != 5 || cfg.CLSID != "{708860E0-F641-4611-8895-7D867DD3675B}" || len(cfg.IIDs) < 2 {
		t.Fatalf("chrome abe config: %+v ok=%v", cfg, ok)
	}
	if cfg, ok := abeConfigForBrowser("Microsoft Edge"); !ok || cfg.Slot != 8 || len(cfg.IIDs) < 3 {
		t.Fatalf("edge abe config: %+v ok=%v", cfg, ok)
	}
	if _, ok := abeConfigForBrowser("Vivaldi"); ok {
		t.Error("Vivaldi ABE not configured in table; expected ok=false")
	}
	// Разбор APPB-префикса.
	raw := base64.StdEncoding.EncodeToString(append([]byte("APPB"), bytes.Repeat([]byte{7}, 40)...))
	payload, err := parseAppBoundEncryptedKey(raw)
	if err != nil || len(payload) != 40 || payload[0] != 7 {
		t.Fatalf("parseAppBoundEncryptedKey: len=%d err=%v", len(payload), err)
	}
	if _, err := parseAppBoundEncryptedKey(base64.StdEncoding.EncodeToString([]byte("XXXX1234"))); err == nil {
		t.Error("expected error for bad APPB prefix")
	}
	// GUID парсится в mixed-endian layout.
	g, err := parseGUID("{708860E0-F641-4611-8895-7D867DD3675B}")
	if err != nil || g.Data1 != 0x708860E0 || g.Data2 != 0xF641 || g.Data3 != 0x4611 || g.Data4[0] != 0x88 || g.Data4[7] != 0x5B {
		t.Fatalf("parseGUID: %+v err=%v", g, err)
	}
}

func TestShadowCopyWipesAndRemoves(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "Login Data")
	content := []byte("SQLite format 3\x00" + strings.Repeat("secret", 1000))
	if err := os.WriteFile(src, content, 0o600); err != nil {
		t.Fatal(err)
	}
	dst, cleanup, err := shadowCopy(src)
	if err != nil {
		t.Fatal(err)
	}
	copied, err := os.ReadFile(dst)
	if err != nil || !bytes.Equal(copied, content) {
		t.Fatalf("shadow content mismatch: %v", err)
	}
	// Оригинал не изменён.
	orig, _ := os.ReadFile(src)
	if !bytes.Equal(orig, content) {
		t.Fatal("original was modified")
	}
	tmpDir := filepath.Dir(dst)
	cleanup()
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatalf("shadow copy must be removed after cleanup: %v", err)
	}
	if _, err := os.Stat(tmpDir); !os.IsNotExist(err) {
		t.Fatalf("shadow temp dir must be removed: %v", err)
	}
}

func TestShadowCopyMissingFile(t *testing.T) {
	if _, _, err := shadowCopy(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestRunListReports29Browsers(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"--list"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("run --list code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "29 браузеров") {
		t.Fatalf("list output unexpected: %s", out.String())
	}
	// 29 строк браузеров.
	lines := 0
	for _, l := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "[") {
			lines++
		}
	}
	if lines != 29 {
		t.Fatalf("expected 29 browser lines, got %d", lines)
	}
}

func TestRunStdioReturnsValidJSONSchema(t *testing.T) {
	var out, errBuf bytes.Buffer
	// Пустой запрос: браузеров в CI нет → валидный пустой отчёт, а не мусор в stdout.
	code := run([]string{"--stdio"}, strings.NewReader(`{"browsers":["__nonexistent__"],"include_secrets":false}`+"\n"), &out, &errBuf)
	if code != 0 {
		t.Fatalf("stdio code=%d stderr=%s", code, errBuf.String())
	}
	var parsed ImportOutput
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("stdout is not valid JSON: %v (%s)", err, out.String())
	}
	if parsed.SchemaVersion != SchemaVersion || parsed.Tool != "vaultcore-browser-pull" {
		t.Fatalf("unexpected header: %+v", parsed)
	}
	if len(parsed.Results) != 0 {
		t.Fatalf("filtered request should yield no browsers, got %+v", parsed.Results)
	}
}

func TestRunStdioRejectsBadJSON(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"--stdio"}, strings.NewReader("{bad json\n"), &out, &errBuf); code == 0 {
		t.Fatal("expected non-zero code for invalid JSON")
	}
	if out.Len() != 0 {
		t.Fatalf("nothing must be written to stdout on invalid request, got %q", out.String())
	}
}

func TestReadChromiumProfileFromSQLiteShadow(t *testing.T) {
	// Создаём SQLite-базу Login Data с одной записью и проверяем полный путь shadowCopy → query.
	dir := t.TempDir()
	profileDir := filepath.Join(dir, "User Data", "Default")
	if err := os.MkdirAll(profileDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(profileDir, "Login Data")
	db, err := openSQLiteWritable(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE logins (origin_url TEXT, action_url TEXT, username_value TEXT, password_value BLOB, date_created INTEGER, date_last_used INTEGER, blacklisted_by_user INTEGER)`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`INSERT INTO logins VALUES ('https://github.com/login','https://github.com/session','octocat', X'', 0, 0, 0)`)
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	recs, errs := readChromiumProfile(dbPath, "Default", "Google Chrome")
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if len(recs) != 1 {
		t.Fatalf("expected 1 record, got %d", len(recs))
	}
	r := recs[0]
	if r.Username != "octocat" || r.Domain != "github.com" || r.Browser != "Google Chrome" {
		t.Fatalf("unexpected record: %+v", r)
	}
	// Исходная база не должна остаться с -wal/-journal, временный каталог удалён.
	entries, _ := os.ReadDir(filepath.Join(dir, "User Data", "Default"))
	if len(entries) != 1 {
		t.Fatalf("unexpected extra files left in profile: %v", entries)
	}
}

func TestReadChromiumCardsFromWebData(t *testing.T) {
	dir := t.TempDir()
	profileDir := filepath.Join(dir, "User Data", "Default")
	if err := os.MkdirAll(profileDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(profileDir, "Web Data")
	db, err := openSQLiteWritable(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE credit_cards (name_on_card TEXT, expiration_month INTEGER, expiration_year INTEGER, card_number_encrypted BLOB)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO credit_cards VALUES ('VaultCore Test', 12, 2030, X'')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	cards, errs := readChromiumCards(profileDir, "Default", "Google Chrome")
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if len(cards) != 1 {
		t.Fatalf("expected 1 card, got %d", len(cards))
	}
	c := cards[0]
	if c.Name != "VaultCore Test" || c.ExpMonth != "12" || c.ExpYear != "2030" || c.DecryptStatus != "skipped_empty" || c.Browser != "Google Chrome" {
		t.Fatalf("unexpected card: %+v", c)
	}
	// Профиль без Web Data не даёт ошибок.
	if empty, errs2 := readChromiumCards(t.TempDir(), "Default", "Google Chrome"); len(empty) != 0 || len(errs2) != 0 {
		t.Fatalf("missing Web Data must be silent: cards=%v errs=%v", empty, errs2)
	}
	// Расшифровка v10-номера карты тем же ключом, что и пароли Chromium.
	key := bytes.Repeat([]byte{0x42}, 32)
	blob := sealV10GCM(t, key, []byte("4111111111111111"))
	k := &chromiumKeyring{aesKey: key}
	number, status, derr := k.decrypt(blob, "Google Chrome")
	if derr != nil || status != "decrypted" || number != "4111111111111111" {
		t.Fatalf("card decrypt: number=%q status=%q err=%v", number, status, derr)
	}
	// v20 без App-Bound ключа честно помечается skipped_app_bound.
	v20 := append([]byte("v20"), blob[3:]...)
	k2 := &chromiumKeyring{aesKey: key, appBoundErr: errors.New("нет app-bound ключа")}
	if _, st, derr := k2.decrypt(v20, "Google Chrome"); st != "skipped_app_bound" || derr == nil {
		t.Fatalf("expected skipped_app_bound, got status=%q err=%v", st, derr)
	}
}
