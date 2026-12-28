package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"database/sql"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"os"
	"path/filepath"
	"strings"
)

// firefoxLoginsJSON — формат logins.json (Gecko).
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

var (
	errPrimaryPasswordRequired = errors.New("Firefox NSS: установлен Primary Password (укажите --firefox-master-password)")
	errWrongPrimaryPassword    = errors.New("Firefox NSS: неверный Primary Password")
)

// NSS SDR key ID (CKA_ID) для key4.db / logins.json.
var nssKeyID = []byte{0xF8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}

var (
	oidPkcs12PbeSha1TripleDES = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 5, 1, 3}
	oidPbes2                  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPbkdf2                 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidHmacSha1               = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}
	oidHmacSha256             = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidHmacSha384             = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 10}
	oidHmacSha512             = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}
	oidAes128CBC              = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAes192CBC              = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	oidAes256CBC              = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	oidDesEde3CBC             = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
)

type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type encryptedPBE struct {
	Algorithm algorithmIdentifier
	Encrypted []byte
}

type pkcs12PBEParams struct {
	Salt       []byte
	Iterations int
	KeyLength  int `asn1:"optional"`
}

type pbes2Params struct {
	KDF        algorithmIdentifier
	Encryption algorithmIdentifier
}

type pbkdf2Params struct {
	Salt       []byte
	Iterations int
	KeyLength  int                 `asn1:"optional"`
	PRF        algorithmIdentifier `asn1:"optional"`
}

type sdrResult struct {
	KeyID     []byte
	Algorithm algorithmIdentifier
	Encrypted []byte
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errors.New("pkcs7: некорректная длина")
	}
	pad := int(data[len(data)-1])
	if pad == 0 || pad > blockSize || pad > len(data) {
		return nil, errors.New("pkcs7: некорректный padding")
	}
	for _, b := range data[len(data)-pad:] {
		if int(b) != pad {
			return nil, errors.New("pkcs7: повреждённый padding")
		}
	}
	return data[:len(data)-pad], nil
}

func cbcDecrypt(block cipher.Block, iv, ciphertext []byte) ([]byte, error) {
	if len(iv) != block.BlockSize() {
		return nil, errors.New("cbc: неверная длина IV")
	}
	if len(ciphertext) == 0 || len(ciphertext)%block.BlockSize() != 0 {
		return nil, errors.New("cbc: длина шифротекста не кратна блоку")
	}
	plain := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ciphertext)
	return pkcs7Unpad(plain, block.BlockSize())
}

func decrypt3DESCBC(key, iv, ciphertext []byte) ([]byte, error) {
	if len(key) < 24 {
		return nil, errors.New("3des: ключ короче 24 байт")
	}
	block, err := des.NewTripleDESCipher(key[:24])
	if err != nil {
		return nil, err
	}
	return cbcDecrypt(block, iv, ciphertext)
}

func decryptAESCBC(key, iv, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cbcDecrypt(block, iv, ciphertext)
}

// nssPasswordKey: SHA-384 для 48-байтного globalSalt (современный NSS) и SHA-1 иначе.
func nssPasswordKey(globalSalt, primaryPassword []byte) []byte {
	buf := make([]byte, 0, len(globalSalt)+len(primaryPassword))
	buf = append(buf, globalSalt...)
	buf = append(buf, primaryPassword...)
	if len(globalSalt) == 48 {
		h := sha512.Sum384(buf)
		return h[:]
	}
	h := sha1.Sum(buf)
	return h[:]
}

// deriveLegacyPBE — PKCS#12 PBE with SHA1 and 3DES-CBC (NSS nsspkcs5_PBKDF1Extended).
func deriveLegacyPBE(passwordKey, salt []byte, iterations int) (key24, iv8 []byte, err error) {
	if iterations < 1 {
		iterations = 1
	}
	input := append(append([]byte{}, passwordKey...), salt...)
	sum := sha1.Sum(input)
	cur := sum[:]
	for i := 1; i < iterations; i++ {
		next := sha1.Sum(cur)
		cur = next[:]
	}
	paddedLen := len(salt)
	if paddedLen < sha1.Size {
		paddedLen = sha1.Size
	}
	padded := make([]byte, paddedLen)
	copy(padded, salt)

	mac := func(chunks ...[]byte) []byte {
		m := hmac.New(sha1.New, cur)
		for _, c := range chunks {
			m.Write(c)
		}
		return m.Sum(nil)
	}
	state := mac(padded)
	block0 := mac(padded, salt)
	block1 := mac(state, salt)
	derived := append(block0, block1...)
	return derived[:24], derived[32:40], nil
}

func pbkdf2Key(password, salt []byte, iterations, keyLen int, h func() hash.Hash) []byte {
	if iterations < 1 {
		iterations = 1
	}
	prf := hmac.New(h, password)
	hashLen := prf.Size()
	blocks := (keyLen + hashLen - 1) / hashLen
	out := make([]byte, 0, blocks*hashLen)
	buf := make([]byte, 4)
	for block := 1; block <= blocks; block++ {
		prf.Reset()
		prf.Write(salt)
		buf[0] = byte(block >> 24)
		buf[1] = byte(block >> 16)
		buf[2] = byte(block >> 8)
		buf[3] = byte(block)
		prf.Write(buf)
		u := prf.Sum(nil)
		t := append([]byte(nil), u...)
		for i := 1; i < iterations; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

func prfHash(oid asn1.ObjectIdentifier) (func() hash.Hash, error) {
	switch {
	case oid.Equal(oidHmacSha256):
		return sha256.New, nil
	case oid.Equal(oidHmacSha384):
		return sha512.New384, nil
	case oid.Equal(oidHmacSha512):
		return sha512.New, nil
	case oid.Equal(oidHmacSha1), len(oid) == 0:
		return sha1.New, nil
	default:
		return nil, fmt.Errorf("NSS: неподдерживаемый PRF OID %v", oid)
	}
}

// decryptKey4Item расшифровывает ASN.1 DER из key4.db (password-check или nssPrivate.a11).
func decryptKey4Item(der []byte, passwordKey []byte) ([]byte, error) {
	var blob encryptedPBE
	rest, err := asn1.Unmarshal(der, &blob)
	if err != nil {
		return nil, fmt.Errorf("key4.db ASN.1: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("key4.db ASN.1: лишние байты")
	}
	switch {
	case blob.Algorithm.Algorithm.Equal(oidPkcs12PbeSha1TripleDES):
		var params pkcs12PBEParams
		if _, err := asn1.Unmarshal(blob.Algorithm.Parameters.FullBytes, &params); err != nil {
			return nil, fmt.Errorf("PKCS#12 PBE params: %w", err)
		}
		key, iv, err := deriveLegacyPBE(passwordKey, params.Salt, params.Iterations)
		if err != nil {
			return nil, err
		}
		return decrypt3DESCBC(key, iv, blob.Encrypted)
	case blob.Algorithm.Algorithm.Equal(oidPbes2):
		var params pbes2Params
		if _, err := asn1.Unmarshal(blob.Algorithm.Parameters.FullBytes, &params); err != nil {
			return nil, fmt.Errorf("PBES2 params: %w", err)
		}
		if !params.KDF.Algorithm.Equal(oidPbkdf2) {
			return nil, fmt.Errorf("PBES2: неподдерживаемый KDF %v", params.KDF.Algorithm)
		}
		var kdfParams pbkdf2Params
		if _, err := asn1.Unmarshal(params.KDF.Parameters.FullBytes, &kdfParams); err != nil {
			return nil, fmt.Errorf("PBKDF2 params: %w", err)
		}
		hashFn, err := prfHash(kdfParams.PRF.Algorithm)
		if err != nil {
			return nil, err
		}
		keyLen := kdfParams.KeyLength
		if keyLen == 0 {
			switch {
			case params.Encryption.Algorithm.Equal(oidAes128CBC):
				keyLen = 16
			case params.Encryption.Algorithm.Equal(oidAes192CBC):
				keyLen = 24
			default:
				keyLen = 32
			}
		}
		key := pbkdf2Key(passwordKey, kdfParams.Salt, kdfParams.Iterations, keyLen, hashFn)
		var encIV []byte
		if _, err := asn1.Unmarshal(params.Encryption.Parameters.FullBytes, &encIV); err != nil {
			// Parameters — OCTET STRING с IV (иногда с обёрткой).
			var ivRaw asn1.RawValue
			if _, err2 := asn1.Unmarshal(params.Encryption.Parameters.FullBytes, &ivRaw); err2 != nil {
				return nil, fmt.Errorf("PBES2 IV: %w", err)
			}
			encIV = ivRaw.Bytes
		}
		iv := encIV
		if len(iv) == 14 {
			// NSS quirk: IV в DER хранится как 14 байт, реальный IV = 04 0e || iv14.
			iv = append([]byte{0x04, 0x0e}, encIV...)
		}
		if params.Encryption.Algorithm.Equal(oidAes128CBC) ||
			params.Encryption.Algorithm.Equal(oidAes192CBC) ||
			params.Encryption.Algorithm.Equal(oidAes256CBC) {
			return decryptAESCBC(key, iv, blob.Encrypted)
		}
		return nil, fmt.Errorf("PBES2: неподдерживаемый шифр %v", params.Encryption.Algorithm)
	default:
		return nil, fmt.Errorf("key4.db: неподдерживаемый алгоритм %v", blob.Algorithm.Algorithm)
	}
}

func passwordCheckMatches(checkDER, globalSalt, primaryPassword []byte) bool {
	key := nssPasswordKey(globalSalt, primaryPassword)
	plain, err := decryptKey4Item(checkDER, key)
	if err != nil {
		return false
	}
	return bytes.Contains(plain, []byte("password-check"))
}

// selectNSSPassword выбирает пароль (пустой или заданный Primary Password) по password-check.
func selectNSSPassword(globalSalt, checkDER, supplied []byte) ([]byte, error) {
	if len(supplied) > 0 && passwordCheckMatches(checkDER, globalSalt, supplied) {
		return supplied, nil
	}
	if passwordCheckMatches(checkDER, globalSalt, nil) {
		return nil, nil
	}
	if len(supplied) > 0 {
		return nil, errWrongPrimaryPassword
	}
	return nil, errPrimaryPasswordRequired
}

// decryptNSSField расшифровывает encryptedUsername/encryptedPassword из logins.json.
// DER: SEQUENCE { keyId OCTET STRING, AlgorithmIdentifier{OID, IV OCTET STRING}, ciphertext OCTET STRING }.
func decryptNSSField(b64 string, masterKey []byte) (string, error) {
	b64 = strings.TrimSpace(b64)
	if b64 == "" {
		return "", nil
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		if raw, err = base64.RawStdEncoding.DecodeString(b64); err != nil {
			return "", fmt.Errorf("logins.json base64: %w", err)
		}
	}
	var sdr sdrResult
	if _, err := asn1.Unmarshal(raw, &sdr); err != nil {
		return "", fmt.Errorf("logins.json ASN.1: %w", err)
	}
	var iv []byte
	if len(sdr.Algorithm.Parameters.FullBytes) > 0 {
		var ivRaw asn1.RawValue
		if _, err := asn1.Unmarshal(sdr.Algorithm.Parameters.FullBytes, &ivRaw); err == nil && ivRaw.Class == asn1.ClassUniversal && ivRaw.Tag == asn1.TagOctetString {
			iv = ivRaw.Bytes
		}
	}
	var plain []byte
	switch len(iv) {
	case 8:
		plain, err = decrypt3DESCBC(masterKey, iv, sdr.Encrypted)
	case 16:
		plain, err = decryptAESCBC(masterKey, iv, sdr.Encrypted)
	default:
		return "", fmt.Errorf("logins.json: неподдерживаемая длина IV %d", len(iv))
	}
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// key4MasterKeys читает shadow-копию key4.db и возвращает passwordKey и расшифрованные
// кандидаты мастер-ключей (для SDR / as-logins-key).
func key4MasterKeys(key4Path string, suppliedPassword string) (passwordKey []byte, candidates [][]byte, err error) {
	shadow, cleanup, err := shadowCopy(key4Path)
	if err != nil {
		return nil, nil, err
	}
	defer cleanup()
	db, err := openSQLite(shadow)
	if err != nil {
		return nil, nil, err
	}
	defer db.Close()

	var item1, item2 []byte
	if err := db.QueryRow(`SELECT item1, item2 FROM metaData WHERE id = 'password'`).Scan(&item1, &item2); err != nil {
		if e2 := db.QueryRow(`SELECT item1, item2 FROM metadata WHERE id = 'password'`).Scan(&item1, &item2); e2 != nil {
			return nil, nil, fmt.Errorf("key4.db metadata: %w", err)
		}
	}
	pw, err := selectNSSPassword(item1, item2, []byte(suppliedPassword))
	if err != nil {
		return nil, nil, err
	}
	passwordKey = nssPasswordKey(item1, pw)

	rows, err := db.Query(`SELECT a3, a11, a102 FROM nssPrivate`)
	if err != nil {
		return nil, nil, fmt.Errorf("key4.db nssPrivate: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var label, a11, a102 []byte
		if err := rows.Scan(&label, &a11, &a102); err != nil {
			continue
		}
		if len(a11) == 0 {
			continue
		}
		isSDR := bytes.Equal(a102, nssKeyID)
		isLoginsKey := string(label) == "as-logins-key"
		if !isSDR && !isLoginsKey {
			continue
		}
		plain, derr := decryptKey4Item(a11, passwordKey)
		if derr != nil || len(plain) < 24 {
			continue
		}
		if isLoginsKey {
			// as-logins-key (AES-256) имеет приоритет для logins.db.
			candidates = append([][]byte{plain}, candidates...)
		} else {
			candidates = append(candidates, plain)
		}
	}
	if len(candidates) == 0 {
		return passwordKey, nil, errors.New("key4.db: не удалось расшифровать мастер-ключ NSS")
	}
	return passwordKey, candidates, nil
}

// decryptFirefoxSecret пробует все кандидаты ключей (legacy 3DES / modern AES).
func decryptFirefoxSecret(b64 string, candidates [][]byte) (string, error) {
	var lastErr error
	for _, key := range candidates {
		out, err := decryptNSSField(b64, key)
		if err == nil {
			return out, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("нет ключей NSS")
	}
	return "", lastErr
}

// isLoginsDBActive определяет, использует ли профиль Firefox 144+ logins.db.
func isLoginsDBActive(profileDir string) bool {
	dbPath := filepath.Join(profileDir, "logins.db")
	if !fileExists(dbPath) {
		return false
	}
	prefs, err := os.ReadFile(filepath.Join(profileDir, "prefs.js"))
	if err != nil {
		return !fileExists(filepath.Join(profileDir, "logins.json"))
	}
	return strings.Contains(string(prefs), `user_pref("signon.storage.rust.active", true)`)
}

// readFirefoxLoginsDB читает современное хранилище Firefox 144+ (loginsL/loginsM + JWE secFields).
func readFirefoxLoginsDB(profileDir, profileName, browserName, masterPassword string) ([]LoginRecord, []string, error) {
	var records []LoginRecord
	var errs []string
	key4Path := filepath.Join(profileDir, "key4.db")
	_, candidates, err := key4MasterKeys(key4Path, masterPassword)
	if err != nil {
		return records, errs, err
	}
	var loginsKey []byte
	for _, c := range candidates {
		if len(c) == 32 {
			loginsKey = c
			break
		}
	}
	if len(loginsKey) != 32 {
		return records, errs, errors.New("logins.db: не найден 32-байтный ключ as-logins-key")
	}

	shadow, cleanup, err := shadowCopy(filepath.Join(profileDir, "logins.db"))
	if err != nil {
		return records, errs, err
	}
	defer cleanup()
	db, err := openSQLite(shadow)
	if err != nil {
		return records, errs, err
	}
	defer db.Close()

	for _, table := range []string{"loginsL", "loginsM"} {
		cols, err := tableColumns(db, table)
		if err != nil || !cols["secFields"] {
			continue
		}
		query := fmt.Sprintf("SELECT origin, secFields, COALESCE(timeCreated,0), COALESCE(timeLastUsed,0) FROM %s WHERE secFields IS NOT NULL", table)
		if cols["deleted"] {
			query += " AND (deleted = 0 OR deleted IS NULL)"
		}
		rows, err := db.Query(query)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", table, err))
			continue
		}
		for rows.Next() {
			var origin string
			var secFields []byte
			var created, lastUsed int64
			if err := rows.Scan(&origin, &secFields, &created, &lastUsed); err != nil {
				continue
			}
			u, p, derr := decryptLoginsDBFields(secFields, loginsKey)
			rec := LoginRecord{
				Browser:      browserName,
				Profile:      profileName,
				URL:          origin,
				Domain:       eTLDPlusOne(origin),
				LastUsedUnix: lastUsed / 1000,
				CreatedUnix:  created / 1000,
			}
			if derr != nil {
				rec.DecryptStatus = "failed"
				rec.Error = derr.Error()
			} else {
				rec.Username = u
				rec.Password = p
				rec.DecryptStatus = "decrypted"
			}
			records = append(records, rec)
		}
		_ = rows.Close()
	}
	return records, errs, nil
}

func tableColumns(db *sql.DB, table string) (map[string]bool, error) {
	rows, err := db.Query(fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			continue
		}
		cols[name] = true
	}
	return cols, nil
}

// decryptLoginsDBFields расшифровывает JWE compact (dir/A256GCM) из secFields.
func decryptLoginsDBFields(secFields []byte, key []byte) (username, password string, err error) {
	parts := strings.Split(strings.TrimSpace(string(secFields)), ".")
	if len(parts) != 5 {
		return "", "", fmt.Errorf("secFields JWE: ожидалось 5 сегментов, получено %d", len(parts))
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", "", err
	}
	var header struct {
		Alg string `json:"alg"`
		Enc string `json:"enc"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return "", "", err
	}
	if header.Alg != "dir" || header.Enc != "A256GCM" {
		return "", "", fmt.Errorf("secFields JWE: неподдерживаемый alg/enc %s/%s", header.Alg, header.Enc)
	}
	nonce, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", "", err
	}
	ct, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		return "", "", err
	}
	tag, err := base64.RawURLEncoding.DecodeString(parts[4])
	if err != nil {
		return "", "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", "", err
	}
	plain, err := gcm.Open(nil, nonce, append(ct, tag...), []byte(parts[0]))
	if err != nil {
		return "", "", fmt.Errorf("secFields JWE decrypt: %w", err)
	}
	var payload struct {
		U string `json:"u"`
		P string `json:"p"`
	}
	if err := json.Unmarshal(plain, &payload); err != nil {
		return "", "", err
	}
	return payload.U, payload.P, nil
}

// readFirefoxProfile читает logins.json/key4.db (и logins.db Firefox 144+) профиля.
func readFirefoxProfile(profileDir, profileName, browserName, masterPassword string) ([]LoginRecord, []string) {
	var records []LoginRecord
	var errs []string

	if isLoginsDBActive(profileDir) {
		recs, dbErrs, err := readFirefoxLoginsDB(profileDir, profileName, browserName, masterPassword)
		if err == nil {
			return recs, dbErrs
		}
		if errors.Is(err, errPrimaryPasswordRequired) || errors.Is(err, errWrongPrimaryPassword) {
			errs = append(errs, err.Error())
		} else {
			errs = append(errs, "logins.db: "+err.Error())
		}
		// Продолжаем fallback на logins.json, если он есть.
	}

	loginsPath := filepath.Join(profileDir, "logins.json")
	raw, err := os.ReadFile(loginsPath)
	if err != nil {
		if len(errs) == 0 {
			errs = append(errs, "logins.json: "+err.Error())
		}
		return records, errs
	}
	var parsed firefoxLoginsJSON
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return records, append(errs, "logins.json: "+err.Error())
	}

	key4Path := filepath.Join(profileDir, "key4.db")
	_, candidates, keyErr := key4MasterKeys(key4Path, masterPassword)
	primaryRequired := errors.Is(keyErr, errPrimaryPasswordRequired) || errors.Is(keyErr, errWrongPrimaryPassword)
	if keyErr != nil {
		errs = append(errs, "key4.db: "+keyErr.Error())
	}

	for _, l := range parsed.Logins {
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
		if keyErr != nil || len(candidates) == 0 {
			rec.DecryptStatus = "needs_master_password"
			if primaryRequired {
				rec.Error = errPrimaryPasswordRequired.Error()
			} else if keyErr != nil {
				rec.Error = keyErr.Error()
			} else {
				rec.Error = "Firefox NSS: не найден мастер-ключ"
			}
			records = append(records, rec)
			continue
		}
		username, uErr := decryptFirefoxSecret(l.EncryptedUsername, candidates)
		password, pErr := decryptFirefoxSecret(l.EncryptedPassword, candidates)
		if uErr != nil || pErr != nil {
			rec.DecryptStatus = "failed"
			if pErr != nil {
				rec.Error = pErr.Error()
			} else {
				rec.Error = uErr.Error()
			}
		} else {
			rec.Username = username
			rec.Password = password
			rec.DecryptStatus = "decrypted"
		}
		records = append(records, rec)
	}
	return records, errs
}
