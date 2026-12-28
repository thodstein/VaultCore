package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// localState — нужные поля Local State Chromium.
type localState struct {
	EncryptedKey         string `json:"encrypted_key"`
	AppBoundEncryptedKey string `json:"app_bound_encrypted_key"`
}

type localStateFile struct {
	OSCrypt localState `json:"os_crypt"`
}

func readLocalState(userDataRoot string) (localState, error) {
	raw, err := os.ReadFile(filepath.Join(userDataRoot, "Local State"))
	if err != nil {
		return localState{}, err
	}
	var state localStateFile
	if err := json.Unmarshal(raw, &state); err != nil {
		return localState{}, err
	}
	return state.OSCrypt, nil
}

// chromiumKey читает legacy master_key из Local State (os_crypt.encrypted_key → DPAPI).
func chromiumKey(userDataRoot string) ([]byte, error) {
	state, err := readLocalState(userDataRoot)
	if err != nil {
		return nil, err
	}
	if state.EncryptedKey == "" {
		return nil, errors.New("os_crypt.encrypted_key отсутствует")
	}
	enc, err := base64.StdEncoding.DecodeString(state.EncryptedKey)
	if err != nil {
		return nil, err
	}
	if bytes.HasPrefix(enc, []byte("DPAPI")) {
		enc = enc[5:]
	} else {
		return nil, errors.New("неизвестный префикс ключа (ожидался DPAPI)")
	}
	return dpapiUnprotect(enc)
}

// decryptChromiumPassword расшифровывает password_value v10/v11 (AES-256-GCM с ключом из
// Local State) или старый DPAPI-формат. Для v20 нужен отдельный App-Bound ключ
// (см. decryptChromiumV20). Пароли в Login Data НЕ содержат SHA-256(host_key) префикс
// (он есть только у cookies).
func decryptChromiumPassword(blob []byte, aesKey []byte) (password string, status string, err error) {
	if len(blob) == 0 {
		return "", "failed", errors.New("пустое значение пароля")
	}
	prefix := string(blob[:min(3, len(blob))])
	switch {
	case strings.HasPrefix(prefix, "v10") || strings.HasPrefix(prefix, "v11"):
		if len(blob) < 3+12+16 {
			return "", "failed", errors.New("слишком короткий v10 blob")
		}
		if len(aesKey) == 32 {
			nonce := blob[3 : 3+12]
			ciphertext := blob[3+12:]
			block, err := aes.NewCipher(aesKey)
			if err != nil {
				return "", "failed", err
			}
			gcm, err := cipher.NewGCM(block)
			if err != nil {
				return "", "failed", err
			}
			plain, gcmErr := gcm.Open(nil, nonce, ciphertext, nil)
			if gcmErr == nil {
				return string(plain), "decrypted", nil
			}
			// В ранних версиях v10 мог быть DPAPI-блобом с префиксом.
			if viaDPAPI, dpErr := dpapiUnprotect(blob[3:]); dpErr == nil {
				return string(viaDPAPI), "decrypted", nil
			}
			return "", "failed", gcmErr
		}
		if viaDPAPI, dpErr := dpapiUnprotect(blob[3:]); dpErr == nil {
			return string(viaDPAPI), "decrypted", nil
		}
		return "", "failed", errors.New("нет AES-ключа v10 из Local State")
	case strings.HasPrefix(prefix, "v20"):
		return "", "skipped_app_bound", errors.New("v20 требует App-Bound ключ (decryptChromiumV20)")
	default:
		plain, err := dpapiUnprotect(blob)
		if err != nil {
			return "", "failed", err
		}
		return string(plain), "decrypted", nil
	}
}

// decryptChromiumV20 расшифровывает v20 password_value (AES-256-GCM с App-Bound ключом).
// Формат: "v20" || nonce(12) || ciphertext || tag(16); открытый текст — UTF-8 пароль.
func decryptChromiumV20(blob []byte, appBoundKey []byte) (string, error) {
	if !bytes.HasPrefix(blob, []byte("v20")) {
		return "", errors.New("ожидался v20-префикс")
	}
	if len(appBoundKey) != 32 {
		return "", errors.New("App-Bound ключ должен быть 32 байта")
	}
	if len(blob) < 3+12+16 {
		return "", errors.New("слишком короткий v20 blob")
	}
	block, err := aes.NewCipher(appBoundKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := blob[3 : 3+12]
	plain, err := gcm.Open(nil, nonce, blob[15:], nil)
	if err != nil {
		return "", errors.New("v20 AES-256-GCM: " + err.Error())
	}
	return string(plain), nil
}

// chromeTime переводит timestamp Chrome (100-нс интервалы с 1601-01-01) в Unix-секунды.
func chromeTime(v int64) int64 {
	if v <= 0 {
		return 0
	}
	const epochDiff = 11644473600 // секунд между 1601 и 1970
	sec := v/1_000_000 - epochDiff
	if sec < 0 {
		return 0
	}
	return sec
}

// readChromiumProfile извлекает логины из shadow-копии Login Data.
func readChromiumProfile(dbPath, profileName, browserName string) ([]LoginRecord, []string) {
	var records []LoginRecord
	var errs []string
	if !fileExists(dbPath) {
		return records, errs
	}
	shadow, cleanup, err := shadowCopy(dbPath)
	if err != nil {
		return records, append(errs, "shadow copy: "+err.Error())
	}
	defer cleanup()

	// Ключи читаем из Local State рядом с профилем (v10 — DPAPI, v20 — App-Bound).
	userDataRoot := chromiumUserDataRoot(filepath.Dir(dbPath))
	aesKey, keyErr := chromiumKey(userDataRoot)
	state, stateErr := readLocalState(userDataRoot)
	var appBoundPayload []byte
	var appBoundErr error
	if stateErr != nil {
		appBoundErr = stateErr
	} else if state.AppBoundEncryptedKey == "" {
		appBoundErr = errors.New("os_crypt.app_bound_encrypted_key отсутствует")
	} else {
		appBoundPayload, appBoundErr = parseAppBoundEncryptedKey(state.AppBoundEncryptedKey)
	}
	var v20Key []byte
	var v20KeyErr error
	v20Tried := false
	ensureV20 := func() ([]byte, error) {
		if !v20Tried {
			v20Tried = true
			if appBoundErr == nil {
				v20Key, v20KeyErr = decryptAppBoundKey(appBoundPayload, browserName)
			} else {
				v20KeyErr = appBoundErr
			}
		}
		return v20Key, v20KeyErr
	}

	db, err := openSQLite(shadow)
	if err != nil {
		return records, append(errs, "sqlite: "+err.Error())
	}
	defer db.Close()
	rows, err := db.Query(`SELECT origin_url, action_url, username_value, length(password_value), hex(password_value), date_created, date_last_used, blacklisted_by_user FROM logins ORDER BY date_last_used DESC`)
	if err != nil {
		return records, append(errs, "query logins: "+err.Error())
	}
	defer rows.Close()
	for rows.Next() {
		var origin, action, username string
		var pwLen int
		var pwHex string
		var created, lastUsed int64
		var blacklisted int
		if err := rows.Scan(&origin, &action, &username, &pwLen, &pwHex, &created, &lastUsed, &blacklisted); err != nil {
			errs = append(errs, "scan: "+err.Error())
			continue
		}
		if blacklisted != 0 || (username == "" && pwLen == 0) {
			continue
		}
		blob, decErr := hexDecode(pwHex)
		rec := LoginRecord{
			Browser:      browserName,
			Profile:      profileName,
			URL:          origin,
			Domain:       eTLDPlusOne(origin),
			Username:     username,
			LastUsedUnix: chromeTime(lastUsed),
			CreatedUnix:  chromeTime(created),
		}
		if len(blob) == 0 {
			rec.DecryptStatus = "skipped_empty"
		} else if bytes.HasPrefix(blob, []byte("v20")) {
			key, kerr := ensureV20()
			if kerr != nil {
				rec.DecryptStatus = "skipped_app_bound"
				rec.Error = kerr.Error()
			} else if pw, derr := decryptChromiumV20(blob, key); derr != nil {
				rec.DecryptStatus = "failed"
				rec.Error = derr.Error()
			} else {
				rec.DecryptStatus = "decrypted"
				rec.Password = pw
			}
		} else {
			pw, status, derr := decryptChromiumPassword(blob, aesKey)
			rec.DecryptStatus = status
			if derr != nil {
				rec.Error = derr.Error()
				if keyErr != nil && status == "failed" {
					rec.Error = keyErr.Error() + ": " + derr.Error()
				}
			} else {
				rec.Password = pw
			}
			if decErr != nil {
				rec.Error = decErr.Error()
			}
		}
		records = append(records, rec)
	}
	if err := rows.Err(); err != nil {
		errs = append(errs, "rows: "+err.Error())
	}
	return records, errs
}

func hexDecode(s string) ([]byte, error) {
	if s == "" {
		return nil, nil
	}
	out := make([]byte, len(s)/2)
	for i := 0; i+1 < len(s); i += 2 {
		hi, ok1 := hexVal(s[i])
		lo, ok2 := hexVal(s[i+1])
		if !ok1 || !ok2 {
			return nil, errors.New("некорректный hex")
		}
		out[i/2] = hi<<4 | lo
	}
	return out, nil
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// eTLDPlusOne — упрощённый eTLD+1 (без полного PSL) для дедупликации в core-rust.
func eTLDPlusOne(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	parts := strings.Split(host, ".")
	if len(parts) <= 2 {
		return host
	}
	twoLevel := map[string]bool{
		"co.uk": true, "org.uk": true, "ac.uk": true, "com.au": true, "co.jp": true,
		"com.br": true, "com.cn": true, "co.in": true, "com.mx": true, "com.tr": true,
		"com.ua": true, "co.kr": true, "com.tw": true, "com.hk": true, "co.za": true,
		"com.sg": true, "co.nz": true, "com.ru": true, "github.io": true, "pages.dev": true,
		"vercel.app": true, "netlify.app": true, "herokuapp.com": true,
	}
	last2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if twoLevel[last2] && len(parts) >= 3 {
		return parts[len(parts)-3] + "." + last2
	}
	return last2
}

// sanitizeTime защищает от отрицательных значений.
func sanitizeTime(t time.Time) time.Time {
	if t.IsZero() || t.Unix() < 0 {
		return time.Unix(0, 0)
	}
	return t
}
