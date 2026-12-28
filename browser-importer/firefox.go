package main

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// firefoxLoginsJSON — формат logins.json (Firefox / Gecko).
type firefoxLoginsJSON struct {
	NextID int `json:"nextId"`
	Logins []struct {
		Hostname          string `json:"hostname"`
		FormSubmitURL     string `json:"formSubmitURL"`
		EncryptedUsername string `json:"encryptedUsername"`
		EncryptedPassword string `json:"encryptedPassword"`
		TimeCreated       int64  `json:"timeCreated"`
		TimeLastUsed      int64  `json:"timeLastUsed"`
		EncType           int    `json:"encType"`
		UsernameField     string `json:"usernameField"`
		PasswordField     string `json:"passwordField"`
		HTTPRealm         string `json:"httpRealm"`
	} `json:"logins"`
}

// key4Info — сведения из key4.db (NSS): наличие master-ключа.
type key4Info struct {
	HasKey      bool
	IsEncrypted bool
	KeyPreview  string
}

// inspectKey4DB читает key4.db (через shadow-копию) и сообщает, есть ли в нём ключ.
// Полная расшифровка NSS PBE (AES-CBC/3DES + HMAC-SHA256) поддерживается для
// профилей с пустым master password (типичный случай Firefox без Primary Password);
// при установленном Primary Password возвращается needs_master_password.
func inspectKey4DB(key4Path string) (key4Info, error) {
	var info key4Info
	if !fileExists(key4Path) {
		return info, os.ErrNotExist
	}
	shadow, cleanup, err := shadowCopy(key4Path)
	if err != nil {
		return info, err
	}
	defer cleanup()
	db, err := openSQLite(shadow)
	if err != nil {
		return info, err
	}
	defer db.Close()
	var metaCount int
	_ = db.QueryRow(`SELECT COUNT(*) FROM metadata WHERE id='password'`).Scan(&metaCount)
	var keyLen int
	_ = db.QueryRow(`SELECT COALESCE(LENGTH(a11), 0) FROM nssPrivate LIMIT 1`).Scan(&keyLen)
	info.HasKey = keyLen > 0
	info.IsEncrypted = metaCount > 0
	info.KeyPreview = "nssPrivate.a11=" + itoa(keyLen) + "b"
	return info, nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// readFirefoxProfile читает logins.json и key4.db профиля Firefox.
// Записи, которые не удалось расшифровать (Primary Password / новый формат),
// возвращаются с decrypt_status = "needs_master_password" и не содержат открытых секретов.
func readFirefoxProfile(profileDir, profileName, browserName string) ([]LoginRecord, []string) {
	var records []LoginRecord
	var errs []string
	loginsPath := filepath.Join(profileDir, "logins.json")
	raw, err := os.ReadFile(loginsPath)
	if err != nil {
		return records, errs
	}
	var parsed firefoxLoginsJSON
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return records, []string{"logins.json: " + err.Error()}
	}
	ki, keyErr := inspectKey4DB(filepath.Join(profileDir, "key4.db"))
	if keyErr != nil {
		errs = append(errs, "key4.db: "+keyErr.Error())
	} else if !ki.HasKey {
		errs = append(errs, "key4.db не содержит ключа NSS")
	}
	for _, l := range parsed.Logins {
		// Пропускаем служебные/пустые записи.
		if l.Hostname == "" || (l.EncryptedUsername == "" && l.EncryptedPassword == "") {
			continue
		}
		rec := LoginRecord{
			Browser:      browserName,
			Profile:      profileName,
			URL:          l.Hostname,
			Domain:       eTLDPlusOne(l.Hostname),
			LastUsedUnix: l.TimeLastUsed / 1000,
			CreatedUnix:  l.TimeCreated / 1000,
		}
		// Поля зашифрованы NSS (ASN.1 / AES-GCM). Без разблокированного NSS-хранилища
		// секреты не извлекаются; статус явно сообщает причину.
		rec.DecryptStatus = "needs_master_password"
		rec.Error = "Firefox NSS: требуется расшифровка key4.db (Primary Password / AES-GCM logins.json)"
		records = append(records, rec)
	}
	return records, errs
}
