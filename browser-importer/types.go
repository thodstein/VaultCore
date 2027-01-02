// Package main: VaultCore optional browser importer (Level 1B).
// Reads browser credential databases via shadow copies, decrypts in memory,
// wipes temporary files and writes JSON strictly to stdout (never to disk).
package main

import "time"

// SchemaVersion версия выходного JSON-контракта для core-rust::import.
const SchemaVersion = 4

// Family — семейство браузера.
type Family string

const (
	FamilyChromium Family = "chromium"
	FamilyGecko    Family = "firefox"
)

// LoginRecord — одна учётная запись из браузера.
type LoginRecord struct {
	Browser       string `json:"browser"`
	Profile       string `json:"profile"`
	URL           string `json:"url"`
	Domain        string `json:"domain"`
	Username      string `json:"username"`
	Password      string `json:"password,omitempty"`
	DecryptStatus string `json:"decrypt_status"` // decrypted | failed | skipped_app_bound | needs_master_password
	Error         string `json:"error,omitempty"`
	LastUsedUnix  int64  `json:"last_used_unix,omitempty"`
	CreatedUnix   int64  `json:"created_unix,omitempty"`
}

// CardRecord — банковская карта из браузера (таблица credit_cards Chromium).
type CardRecord struct {
	Browser       string `json:"browser"`
	Profile       string `json:"profile"`
	Name          string `json:"name"`
	ExpMonth      string `json:"exp_month,omitempty"`
	ExpYear       string `json:"exp_year,omitempty"`
	Number        string `json:"number,omitempty"`
	Last4         string `json:"last4,omitempty"`
	DecryptStatus string `json:"decrypt_status"` // decrypted | failed | skipped_empty | skipped_app_bound | redacted
	Error         string `json:"error,omitempty"`
}

// BrowserResult — результат по одному обнаруженному браузеру.
type BrowserResult struct {
	Browser   string        `json:"browser"`
	Family    Family        `json:"family"`
	Profiles  int           `json:"profiles"`
	Logins    int           `json:"logins"`
	Decrypted int           `json:"decrypted"`
	Records   []LoginRecord `json:"records"`
	Cards     []CardRecord  `json:"cards,omitempty"`
	Errors    []string      `json:"errors,omitempty"`
}

// ImportOutput — корневой JSON, выводимый в stdout.
type ImportOutput struct {
	SchemaVersion int             `json:"schema_version"`
	Tool          string          `json:"tool"`
	Version       string          `json:"version"`
	GeneratedAt   string          `json:"generated_at"`
	BrowsersFound int             `json:"browsers_found"`
	TotalLogins   int             `json:"total_logins"`
	TotalDecrypt  int             `json:"total_decrypted"`
	TotalCards    int             `json:"total_cards"`
	Results       []BrowserResult `json:"results"`
}

// ImportRequest — запрос, читаемый из stdin в режиме --stdio (защищённый pipe).
type ImportRequest struct {
	Browsers              []string `json:"browsers,omitempty"` // пусто = все найденные
	IncludeSecrets        bool     `json:"include_secrets"`
	MaxPerBrowser         int      `json:"max_per_browser,omitempty"`
	FirefoxMasterPassword string   `json:"firefox_master_password,omitempty"`
}

func nowUTC() string {
	return time.Now().UTC().Format(time.RFC3339)
}
