package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// ---- DER helpers ----

func derLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	if n < 0x100 {
		return []byte{0x81, byte(n)}
	}
	return []byte{0x82, byte(n >> 8), byte(n)}
}

func derTLV(tag byte, content []byte) []byte {
	out := []byte{tag}
	out = append(out, derLen(len(content))...)
	return append(out, content...)
}

func derInt(v int) []byte {
	if v == 0 {
		return derTLV(0x02, []byte{0})
	}
	var buf []byte
	for x := v; x > 0; x >>= 8 {
		buf = append([]byte{byte(x & 0xff)}, buf...)
	}
	if buf[0]&0x80 != 0 {
		buf = append([]byte{0}, buf...)
	}
	return derTLV(0x02, buf)
}

func derSeq(parts ...[]byte) []byte {
	var body []byte
	for _, p := range parts {
		body = append(body, p...)
	}
	return derTLV(0x30, body)
}

func derOID(oid asn1.ObjectIdentifier) []byte {
	b, _ := asn1.Marshal(oid)
	return b
}

func derOctet(b []byte) []byte { return derTLV(0x04, b) }

func pkcs7Pad(data []byte, blockSize int) []byte {
	pad := blockSize - len(data)%blockSize
	out := append([]byte(nil), data...)
	for i := 0; i < pad; i++ {
		out = append(out, byte(pad))
	}
	return out
}

func cbcEncryptBlock(block cipher.Block, iv, plain []byte) []byte {
	pad := pkcs7Pad(plain, block.BlockSize())
	out := make([]byte, len(pad))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, pad)
	return out
}

func encrypt3DES(t *testing.T, key, iv, plain []byte) []byte {
	t.Helper()
	b, err := des.NewTripleDESCipher(key[:24])
	if err != nil {
		t.Fatal(err)
	}
	return cbcEncryptBlock(b, iv, plain)
}

func encryptAES(t *testing.T, key, iv, plain []byte) []byte {
	t.Helper()
	b, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	return cbcEncryptBlock(b, iv, plain)
}

// legacyBlob строит PKCS#12 PBE with SHA1 and 3DES-CBC DER (как в key4.db).
func legacyBlob(t *testing.T, passwordKey, salt, plain []byte, iterations int) []byte {
	t.Helper()
	key, iv, err := deriveLegacyPBE(passwordKey, salt, iterations)
	if err != nil {
		t.Fatal(err)
	}
	ct := encrypt3DES(t, key, iv, plain)
	params := derSeq(derOctet(salt), derInt(iterations))
	alg := derSeq(derOID(oidPkcs12PbeSha1TripleDES), params)
	return derSeq(alg, derOctet(ct))
}

// pbes2Blob строит PBES2/PBKDF2-HMAC-SHA256/AES-256-CBC DER (как в современном key4.db).
func pbes2Blob(t *testing.T, passwordKey, salt, plain []byte, iterations int, prf asn1.ObjectIdentifier) []byte {
	t.Helper()
	hashNew := sha256.New
	if prf.Equal(oidHmacSha384) {
		hashNew = sha512.New384
	}
	key := pbkdf2Key(passwordKey, salt, iterations, 32, hashNew)
	// NSS quirk: реальный IV = 04 0e || 14 случайных байт, в DER хранятся последние 14.
	iv16 := append([]byte{0x04, 0x0e}, bytes.Repeat([]byte{0x3A}, 14)...)
	ct := encryptAES(t, key, iv16, plain)
	prfSeq := derSeq(derOID(prf))
	kdfParams := derSeq(derOctet(salt), derInt(iterations), derInt(32), prfSeq)
	kdf := derSeq(derOID(oidPbkdf2), kdfParams)
	encAlg := derSeq(derOID(oidAes256CBC), derOctet(iv16[2:]))
	pbes2 := derSeq(kdf, encAlg)
	alg := derSeq(derOID(oidPbes2), pbes2)
	return derSeq(alg, derOctet(ct))
}

// extractSDRDER строит ASN.1 DER для поля encryptedUsername/encryptedPassword.
func sdrDER(t *testing.T, key, iv, plain []byte, oid asn1.ObjectIdentifier) string {
	t.Helper()
	var ct []byte
	if len(iv) == 8 {
		ct = encrypt3DES(t, key, iv, plain)
	} else {
		ct = encryptAES(t, key, iv, plain)
	}
	alg := derSeq(derOID(oid), derOctet(iv))
	der := derSeq(derOctet(nssKeyID), alg, derOctet(ct))
	return base64.StdEncoding.EncodeToString(der)
}

func writeKey4DB(t *testing.T, path string, globalSalt, passwordCheckDER, a11DER, keyID []byte, label string) {
	t.Helper()
	db, err := openSQLiteWritable(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE metadata (id TEXT PRIMARY KEY, item1 BLOB, item2 BLOB)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE nssPrivate (id INTEGER PRIMARY KEY, a3 BLOB, a11 BLOB, a102 BLOB)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO metadata (id, item1, item2) VALUES ('password', ?, ?)`, globalSalt, passwordCheckDER); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO nssPrivate (a3, a11, a102) VALUES (?, ?, ?)`, []byte(label), a11DER, keyID); err != nil {
		t.Fatal(err)
	}
}

func TestPBKDF2KnownVector(t *testing.T) {
	// RFC-vector PBKDF2-HMAC-SHA256(password, salt, 1, 32).
	got := pbkdf2Key([]byte("password"), []byte("salt"), 1, 32, sha256.New)
	want := []byte{
		0x12, 0x0f, 0xb6, 0xcf, 0xfc, 0xf8, 0xb3, 0x2c, 0x43, 0xe7, 0x22, 0x52, 0x56, 0xc4, 0xf8, 0x37,
		0xa8, 0x65, 0x48, 0xc9, 0x2c, 0xcc, 0x35, 0x48, 0x08, 0x05, 0x98, 0x7c, 0xb7, 0x0b, 0xe1, 0x7b,
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("pbkdf2 mismatch: %x", got)
	}
	got2 := pbkdf2Key([]byte("password"), []byte("salt"), 2, 32, sha256.New)
	want2 := []byte{
		0xae, 0x4d, 0x0c, 0x95, 0xaf, 0x6b, 0x46, 0xd3, 0x2d, 0x0a, 0xdf, 0xf9, 0x28, 0xf0, 0x6d, 0xd0,
		0x2a, 0x30, 0x3f, 0x8e, 0xf3, 0xc2, 0x51, 0xdf, 0xd6, 0xe2, 0xd8, 0x5a, 0x95, 0x47, 0x4c, 0x43,
	}
	if !bytes.Equal(got2, want2) {
		t.Fatalf("pbkdf2 iter=2 mismatch: %x", got2)
	}
}

func TestNSSPasswordKeySha1AndSha384(t *testing.T) {
	salt20 := bytes.Repeat([]byte{0x11}, 20)
	h1 := sha1.Sum(append(append([]byte{}, salt20...), []byte("pw")...))
	if got := nssPasswordKey(salt20, []byte("pw")); !bytes.Equal(got, h1[:]) {
		t.Fatalf("SHA1 passwordKey mismatch: %x", got)
	}
	salt48 := bytes.Repeat([]byte{0x22}, 48)
	h384 := sha512.Sum384(append(append([]byte{}, salt48...), []byte("pw")...))
	if got := nssPasswordKey(salt48, []byte("pw")); !bytes.Equal(got, h384[:]) {
		t.Fatalf("SHA384 passwordKey mismatch: %x", got)
	}
}

func TestFirefoxNSSLegacy3DESProfileDecrypts(t *testing.T) {
	dir := t.TempDir()
	profile := filepath.Join(dir, "profile")
	if err := os.MkdirAll(profile, 0o700); err != nil {
		t.Fatal(err)
	}
	globalSalt := bytes.Repeat([]byte{0x21}, 20)
	passwordKey := nssPasswordKey(globalSalt, nil)
	masterKey := bytes.Repeat([]byte{0x5A}, 24)
	checkDER := legacyBlob(t, passwordKey, globalSalt, []byte("password-check"), 1)
	a11DER := legacyBlob(t, passwordKey, globalSalt, masterKey, 1)
	writeKey4DB(t, filepath.Join(profile, "key4.db"), globalSalt, checkDER, a11DER, nssKeyID, "Master Key")

	iv := bytes.Repeat([]byte{0x07}, 8)
	encUser := sdrDER(t, masterKey, iv, []byte("alice@example.com"), oidDesEde3CBC)
	encPass := sdrDER(t, masterKey, iv, []byte("Legacy-Pa55!"), oidDesEde3CBC)
	logins := map[string]any{
		"nextId": 2,
		"logins": []map[string]any{
			{
				"hostname":          "https://example.com",
				"formSubmitURL":     "https://example.com/login",
				"encryptedUsername": encUser,
				"encryptedPassword": encPass,
				"timeCreated":       1650000000000,
				"timeLastUsed":      1660000000000,
			},
		},
	}
	raw, _ := json.Marshal(logins)
	if err := os.WriteFile(filepath.Join(profile, "logins.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	recs, errs := readFirefoxProfile(profile, "default", "Mozilla Firefox", "")
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if len(recs) != 1 {
		t.Fatalf("expected 1 record, got %d", len(recs))
	}
	r := recs[0]
	if r.DecryptStatus != "decrypted" || r.Username != "alice@example.com" || r.Password != "Legacy-Pa55!" {
		t.Fatalf("record: %+v", r)
	}
	if r.Domain != "example.com" || r.CreatedUnix != 1650000000 || r.LastUsedUnix != 1660000000 {
		t.Fatalf("metadata: %+v", r)
	}
}

func TestFirefoxNSSModernPBES2AndPrimaryPassword(t *testing.T) {
	dir := t.TempDir()
	profile := filepath.Join(dir, "profile")
	if err := os.MkdirAll(profile, 0o700); err != nil {
		t.Fatal(err)
	}
	globalSalt := bytes.Repeat([]byte{0x42}, 48)
	primary := []byte("hunter2")
	passwordKey := nssPasswordKey(globalSalt, primary) // SHA-384
	if len(passwordKey) != 48 {
		t.Fatalf("expected 48-byte SHA-384 passwordKey, got %d", len(passwordKey))
	}
	salt := bytes.Repeat([]byte{0x99}, 32)
	masterKey := bytes.Repeat([]byte{0x3C}, 32)
	checkDER := pbes2Blob(t, passwordKey, salt, []byte("password-check"), 2, oidHmacSha256)
	a11DER := pbes2Blob(t, passwordKey, salt, masterKey, 2, oidHmacSha256)
	writeKey4DB(t, filepath.Join(profile, "key4.db"), globalSalt, checkDER, a11DER, nssKeyID, "Master Key")

	iv := bytes.Repeat([]byte{0x11}, 16)
	encUser := sdrDER(t, masterKey, iv, []byte("bob@example.com"), oidAes256CBC)
	encPass := sdrDER(t, masterKey, iv, []byte("AES-Profile-Pa55!"), oidAes256CBC)
	logins := map[string]any{
		"nextId": 2,
		"logins": []map[string]any{
			{
				"hostname":          "https://secure.example.org",
				"encryptedUsername": encUser,
				"encryptedPassword": encPass,
				"timeCreated":       1,
				"timeLastUsed":      2,
			},
		},
	}
	raw, _ := json.Marshal(logins)
	if err := os.WriteFile(filepath.Join(profile, "logins.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Без Primary Password — статус needs_master_password (без секретов).
	recs, _ := readFirefoxProfile(profile, "default", "Mozilla Firefox", "")
	if len(recs) != 1 || recs[0].DecryptStatus != "needs_master_password" || recs[0].Password != "" || recs[0].Username != "" {
		t.Fatalf("without primary password: %+v", recs)
	}
	// Неверный Primary Password.
	recs, _ = readFirefoxProfile(profile, "default", "Mozilla Firefox", "wrong")
	if len(recs) != 1 || recs[0].DecryptStatus != "needs_master_password" {
		t.Fatalf("wrong primary password: %+v", recs)
	}
	// Верный Primary Password → расшифровка AES-256-CBC.
	recs, errs := readFirefoxProfile(profile, "default", "Mozilla Firefox", "hunter2")
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if len(recs) != 1 || recs[0].DecryptStatus != "decrypted" || recs[0].Username != "bob@example.com" || recs[0].Password != "AES-Profile-Pa55!" {
		t.Fatalf("with primary password: %+v errs=%v", recs, errs)
	}
}

func TestFirefoxLoginsDBJWE(t *testing.T) {
	dir := t.TempDir()
	profile := filepath.Join(dir, "profile")
	if err := os.MkdirAll(profile, 0o700); err != nil {
		t.Fatal(err)
	}
	globalSalt := bytes.Repeat([]byte{0x24}, 20)
	passwordKey := nssPasswordKey(globalSalt, nil)
	loginsKey := bytes.Repeat([]byte{0x7E}, 32)
	salt := bytes.Repeat([]byte{0x55}, 16)
	checkDER := legacyBlob(t, passwordKey, globalSalt, []byte("password-check"), 1)
	a11DER := pbes2Blob(t, passwordKey, salt, loginsKey, 1, oidHmacSha256)
	writeKey4DB(t, filepath.Join(profile, "key4.db"), globalSalt, checkDER, a11DER, bytes.Repeat([]byte{0xAB}, 16), "as-logins-key")
	if err := os.WriteFile(filepath.Join(profile, "prefs.js"), []byte(`user_pref("signon.storage.rust.active", true);`), 0o600); err != nil {
		t.Fatal(err)
	}

	headerSeg := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"dir","enc":"A256GCM"}`))
	nonce := bytes.Repeat([]byte{0x09}, 12)
	block, _ := aes.NewCipher(loginsKey)
	gcm, _ := cipher.NewGCM(block)
	payload, _ := json.Marshal(map[string]string{"u": "carol@example.com", "p": "JWE-Pa55!"})
	sealed := gcm.Seal(nil, nonce, payload, []byte(headerSeg))
	ct := sealed[:len(sealed)-16]
	tag := sealed[len(sealed)-16:]
	secFields := headerSeg + ".." + base64.RawURLEncoding.EncodeToString(nonce) + "." +
		base64.RawURLEncoding.EncodeToString(ct) + "." + base64.RawURLEncoding.EncodeToString(tag)

	db, err := openSQLiteWritable(filepath.Join(profile, "logins.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE loginsL (guid TEXT, origin TEXT, secFields TEXT, timeCreated INTEGER, timeLastUsed INTEGER, deleted INTEGER DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE loginsM (guid TEXT, origin TEXT, secFields TEXT, timeCreated INTEGER, timeLastUsed INTEGER, deleted INTEGER DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO loginsL (guid, origin, secFields, timeCreated, timeLastUsed, deleted) VALUES ('g1', 'https://dav.example.com', ?, 1000000, 2000000, 0)`, secFields); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO loginsL (guid, origin, secFields, timeCreated, timeLastUsed, deleted) VALUES ('g2', 'https://deleted.example.com', ?, 0, 0, 1)`, secFields); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	recs, errs := readFirefoxProfile(profile, "default", "Mozilla Firefox", "")
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if len(recs) != 1 || recs[0].DecryptStatus != "decrypted" || recs[0].Username != "carol@example.com" || recs[0].Password != "JWE-Pa55!" {
		t.Fatalf("logins.db record: %+v", recs)
	}
}
