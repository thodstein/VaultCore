package main

import (
	"os"
	"path/filepath"
	"strings"
)

// BrowserDef описывает один из 29 поддерживаемых браузеров.
type BrowserDef struct {
	Name   string
	Family Family
	// RelPaths — пути относительно базовых каталогов (LocalAppData, AppData, UserProfile).
	// Каждый элемент — пара {base, rel} в BasePaths.
	Paths []ProfilePath
}

// ProfilePath — шаблон пути к каталогу данных браузера.
type ProfilePath struct {
	Base BaseDir
	Rel  string // может содержать * (профили)
}

// BaseDir — базовая директория Windows.
type BaseDir int

const (
	BaseLocalAppData BaseDir = iota
	BaseAppData
	BaseUserProfile
)

// AllBrowsers — ровно 29 браузеров (Chromium + Gecko).
var AllBrowsers = []BrowserDef{
	// --- Chromium-based (21) ---
	{Name: "Google Chrome", Family: FamilyChromium, Paths: []ProfilePath{{BaseLocalAppData, `Google\Chrome\User Data`}}},
	{Name: "Google Chrome Beta", Family: FamilyChromium, Paths: []ProfilePath{{BaseLocalAppData, `Google\Chrome Beta\User Data`}}},
	{Name: "Google Chrome Dev", Family: FamilyChromium, Paths: []ProfilePath{{BaseLocalAppData, `Google\Chrome Dev\User Data`}}},
	{Name: "Google Chrome Canary", Family: FamilyChromium, Paths: []ProfilePath{{BaseLocalAppData, `Google\Chrome SxS\User Data`}}},
	{Name: "Microsoft Edge", Family: FamilyChromium, Paths: []ProfilePath{{BaseLocalAppData, `Microsoft\Edge\User Data`}}},
	{Name: "Microsoft Edge Beta", Family: FamilyChromium, Paths: []ProfilePath{{BaseLocalAppData, `Microsoft\Edge Beta\User Data`}}},
	{Name: "Microsoft Edge Dev", Family: FamilyChromium, Paths: []ProfilePath{{BaseLocalAppData, `Microsoft\Edge Dev\User Data`}}},
	{Name: "Brave", Family: FamilyChromium, Paths: []ProfilePath{{BaseLocalAppData, `BraveSoftware\Brave-Browser\User Data`}}},
	{Name: "Brave Beta", Family: FamilyChromium, Paths: []ProfilePath{{BaseLocalAppData, `BraveSoftware\Brave-Browser-Beta\User Data`}}},
	{Name: "Brave Nightly", Family: FamilyChromium, Paths: []ProfilePath{{BaseLocalAppData, `BraveSoftware\Brave-Browser-Nightly\User Data`}}},
	{Name: "Vivaldi", Family: FamilyChromium, Paths: []ProfilePath{{BaseLocalAppData, `Vivaldi\User Data`}}},
	{Name: "Vivaldi Snapshot", Family: FamilyChromium, Paths: []ProfilePath{{BaseLocalAppData, `Vivaldi Snapshot\User Data`}}},
	{Name: "Opera", Family: FamilyChromium, Paths: []ProfilePath{{BaseAppData, `Opera Software\Opera Stable`}}},
	{Name: "Opera GX", Family: FamilyChromium, Paths: []ProfilePath{{BaseAppData, `Opera Software\Opera GX Stable`}}},
	{Name: "Yandex Browser", Family: FamilyChromium, Paths: []ProfilePath{{BaseLocalAppData, `Yandex\YandexBrowser\User Data`}}},
	{Name: "Chromium", Family: FamilyChromium, Paths: []ProfilePath{{BaseLocalAppData, `Chromium\User Data`}}},
	{Name: "Cent Browser", Family: FamilyChromium, Paths: []ProfilePath{{BaseLocalAppData, `CentBrowser\User Data`}}},
	{Name: "360 Extreme Explorer", Family: FamilyChromium, Paths: []ProfilePath{{BaseLocalAppData, `360Chrome\Chrome\User Data`}}},
	{Name: "360 Secure Browser", Family: FamilyChromium, Paths: []ProfilePath{{BaseLocalAppData, `360se6\User Data`}}},
	{Name: "QQ Browser", Family: FamilyChromium, Paths: []ProfilePath{{BaseLocalAppData, `Tencent\QQBrowser\User Data`}}},
	{Name: "Sogou Explorer", Family: FamilyChromium, Paths: []ProfilePath{{BaseLocalAppData, `SogouExplorer\Webkit`}}},
	// --- Gecko / Firefox-based (8) ---
	{Name: "Mozilla Firefox", Family: FamilyGecko, Paths: []ProfilePath{{BaseAppData, `Mozilla\Firefox`}}},
	{Name: "Firefox ESR", Family: FamilyGecko, Paths: []ProfilePath{{BaseAppData, `Mozilla\Firefox`}}},
	{Name: "Waterfox", Family: FamilyGecko, Paths: []ProfilePath{{BaseAppData, `Waterfox`}}},
	{Name: "LibreWolf", Family: FamilyGecko, Paths: []ProfilePath{{BaseAppData, `LibreWolf`}}},
	{Name: "Pale Moon", Family: FamilyGecko, Paths: []ProfilePath{{BaseAppData, `Moonchild Productions\Pale Moon`}}},
	{Name: "Basilisk", Family: FamilyGecko, Paths: []ProfilePath{{BaseAppData, `Moonchild Productions\Basilisk`}}},
	{Name: "SeaMonkey", Family: FamilyGecko, Paths: []ProfilePath{{BaseAppData, `Mozilla\SeaMonkey`}}},
	{Name: "Tor Browser", Family: FamilyGecko, Paths: []ProfilePath{{BaseLocalAppData, `Tor Browser\Browser\TorBrowser\Data\Browser`}}},
}

// baseDirPath возвращает абсолютный путь базовой директории или "".
func baseDirPath(b BaseDir) string {
	switch b {
	case BaseLocalAppData:
		if v := os.Getenv("LOCALAPPDATA"); v != "" {
			return v
		}
		return filepath.Join(os.Getenv("USERPROFILE"), "AppData", "Local")
	case BaseAppData:
		if v := os.Getenv("APPDATA"); v != "" {
			return v
		}
		return filepath.Join(os.Getenv("USERPROFILE"), "AppData", "Roaming")
	case BaseUserProfile:
		return os.Getenv("USERPROFILE")
	}
	return ""
}

// expandRel подставляет переменные окружения в относительный путь.
func expandRel(rel string) string {
	rel = strings.ReplaceAll(rel, "%LOCALAPPDATA%", baseDirPath(BaseLocalAppData))
	rel = strings.ReplaceAll(rel, "%APPDATA%", baseDirPath(BaseAppData))
	rel = strings.ReplaceAll(rel, "%USERPROFILE%", baseDirPath(BaseUserProfile))
	return rel
}

// chromiumProfileDirs находит каталоги профилей внутри User Data.
func chromiumProfileDirs(userData string) []string {
	var out []string
	entries, err := os.ReadDir(userData)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if name == "Default" || strings.HasPrefix(name, "Profile ") || name == "Guest Profile" || name == "System Profile" {
			// Профиль считается существующим, если есть Login Data или Web Data.
			if fileExists(filepath.Join(userData, name, "Login Data")) || fileExists(filepath.Join(userData, name, "Web Data")) {
				out = append(out, filepath.Join(userData, name))
			}
		}
	}
	return out
}

// geckoProfileDirs находит профили Firefox-подобных браузеров по profiles.ini
// (а если его нет — сканирует каталог Profiles).
func geckoProfileDirs(root string) []string {
	var out []string
	ini := filepath.Join(root, "profiles.ini")
	if data, err := os.ReadFile(ini); err == nil {
		lines := strings.Split(string(data), "\n")
		isRelative := true
		pathVal := ""
		flush := func() {
			if pathVal == "" {
				return
			}
			p := pathVal
			if isRelative {
				p = filepath.Join(root, filepath.FromSlash(pathVal))
			}
			if dirExists(p) {
				out = append(out, p)
			}
			pathVal = ""
			isRelative = true
		}
		for _, line := range lines {
			line = strings.TrimSpace(line)
			switch {
			case strings.HasPrefix(line, "[Profile"):
				flush()
			case strings.HasPrefix(line, "Path="):
				pathVal = strings.TrimPrefix(line, "Path=")
			case strings.HasPrefix(line, "IsRelative="):
				isRelative = strings.TrimPrefix(line, "IsRelative=") == "1"
			}
		}
		flush()
	}
	if len(out) == 0 {
		profiles := filepath.Join(root, "Profiles")
		if entries, err := os.ReadDir(profiles); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					out = append(out, filepath.Join(profiles, e.Name()))
				}
			}
		}
	}
	return out
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func dirExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

// discoverBrowser находит существующие профили браузера.
func discoverBrowser(def BrowserDef) []string {
	seen := map[string]bool{}
	var out []string
	for _, pp := range def.Paths {
		rel := expandRel(pp.Rel)
		var abs string
		if filepath.IsAbs(rel) {
			abs = rel
		} else {
			base := baseDirPath(pp.Base)
			if base == "" {
				continue
			}
			abs = filepath.Join(base, rel)
		}
		if !dirExists(abs) {
			continue
		}
		var profiles []string
		switch {
		case def.Family == FamilyChromium && (fileExists(filepath.Join(abs, "Local State")) || dirExists(filepath.Join(abs, "Default"))):
			profiles = chromiumProfileDirs(abs)
		case def.Family == FamilyGecko && (fileExists(filepath.Join(abs, "profiles.ini")) || dirExists(filepath.Join(abs, "Profiles"))):
			profiles = geckoProfileDirs(abs)
		}
		for _, p := range profiles {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out
}

// chromiumUserDataRoot возвращает корень User Data (с Local State) по каталогу профиля.
func chromiumUserDataRoot(profileDir string) string {
	return filepath.Dir(profileDir)
}
