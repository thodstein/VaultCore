package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Version — версия модуля (синхронизируется с тегом релиза в CI).
const Version = "1.3.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run — тестируемая точка входа CLI.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("vaultcore-browser-pull", flag.ContinueOnError)
	fs.SetOutput(stderr)
	list := fs.Bool("list", false, "показать 29 поддерживаемых браузеров и найденные профили (без чтения паролей)")
	stdio := fs.Bool("stdio", false, "режим защищённого pipe: запрос JSON из stdin (ImportRequest), ответ JSON в stdout")
	includeSecrets := fs.Bool("secrets", true, "включать расшифрованные пароли в вывод")
	pretty := fs.Bool("pretty", true, "форматировать JSON с отступами")
	browsersFlag := fs.String("browsers", "", "фильтр: имена браузеров через запятую (подстрока, без учёта регистра)")
	firefoxMasterPassword := fs.String("firefox-master-password", "", "Primary Password Firefox NSS (если установлен; по умолчанию пустой)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *list {
		fmt.Fprintf(stdout, "VaultCore browser-importer %s: %d браузеров\n", Version, len(AllBrowsers))
		for _, b := range AllBrowsers {
			profiles := discoverBrowser(b)
			status := "не найден"
			if len(profiles) > 0 {
				status = fmt.Sprintf("профилей: %d", len(profiles))
			}
			fmt.Fprintf(stdout, "  [%s] %-24s %s\n", b.Family, b.Name, status)
		}
		return 0
	}

	filter := map[string]bool{}
	for _, s := range strings.Split(*browsersFlag, ",") {
		if t := strings.ToLower(strings.TrimSpace(s)); t != "" {
			filter[t] = true
		}
	}
	if *stdio {
		reader := bufio.NewReader(stdin)
		line, err := reader.ReadString('\n')
		if err != nil && len(strings.TrimSpace(line)) == 0 {
			fmt.Fprintln(stderr, "vaultcore-browser-pull: пустой запрос в stdin")
			return 2
		}
		var req ImportRequest
		if strings.TrimSpace(line) != "" {
			if err := json.Unmarshal([]byte(line), &req); err != nil {
				fmt.Fprintln(stderr, "vaultcore-browser-pull: некорректный JSON запроса:", err)
				return 2
			}
		} else {
			req.IncludeSecrets = *includeSecrets
		}
		for _, b := range req.Browsers {
			filter[strings.ToLower(strings.TrimSpace(b))] = true
		}
		*includeSecrets = req.IncludeSecrets
		if req.FirefoxMasterPassword != "" {
			*firefoxMasterPassword = req.FirefoxMasterPassword
		}
	}

	out := buildOutput(filter, *includeSecrets, *firefoxMasterPassword)
	var data []byte
	var err error
	if *pretty {
		data, err = json.MarshalIndent(out, "", "  ")
	} else {
		data, err = json.Marshal(out)
	}
	if err != nil {
		fmt.Fprintln(stderr, "vaultcore-browser-pull: marshal:", err)
		return 1
	}
	// Строго stdout; никаких временных файлов и логов с секретами.
	_, _ = stdout.Write(data)
	_, _ = stdout.Write([]byte("\n"))
	return 0
}

// buildOutput обходит все 29 браузеров, находит профили, теневые копии и записи.
func buildOutput(filter map[string]bool, includeSecrets bool, firefoxMasterPassword string) ImportOutput {
	out := ImportOutput{
		SchemaVersion: SchemaVersion,
		Tool:          "vaultcore-browser-pull",
		Version:       Version,
		GeneratedAt:   nowUTC(),
		Results:       []BrowserResult{},
	}
	seenProfile := map[string]bool{}
	for _, def := range AllBrowsers {
		if len(filter) > 0 && !matchFilter(filter, def.Name) {
			continue
		}
		profiles := discoverBrowser(def)
		if len(profiles) == 0 {
			continue
		}
		res := BrowserResult{Browser: def.Name, Family: def.Family, Records: []LoginRecord{}}
		for _, prof := range profiles {
			// Firefox ESR делит профили с Mozilla Firefox — не дублируем.
			key := string(def.Family) + "|" + prof
			if seenProfile[key] {
				continue
			}
			seenProfile[key] = true
			res.Profiles++
			name := profileLabel(prof)
			var recs []LoginRecord
			var errs []string
			if def.Family == FamilyChromium {
				recs, errs = readChromiumProfile(filepath.Join(prof, "Login Data"), name, def.Name)
				cardRecs, cardErrs := readChromiumCards(prof, name, def.Name)
				errs = append(errs, cardErrs...)
				for _, c := range cardRecs {
					if !includeSecrets {
						c.Number = ""
						if c.DecryptStatus == "decrypted" {
							c.DecryptStatus = "redacted"
						}
					}
					res.Cards = append(res.Cards, c)
					out.TotalCards++
				}
			} else {
				recs, errs = readFirefoxProfile(prof, name, def.Name, firefoxMasterPassword)
			}
			res.Errors = append(res.Errors, errs...)
			for _, r := range recs {
				if !includeSecrets {
					r.Password = ""
					if r.DecryptStatus == "decrypted" {
						r.DecryptStatus = "redacted"
					}
				}
				res.Records = append(res.Records, r)
				res.Logins++
				if r.DecryptStatus == "decrypted" {
					res.Decrypted++
				}
			}
		}
		if len(res.Records) == 0 && len(res.Cards) == 0 && len(res.Errors) == 0 {
			continue
		}
		out.BrowsersFound++
		out.TotalLogins += res.Logins
		out.TotalDecrypt += res.Decrypted
		out.Results = append(out.Results, res)
	}
	sort.SliceStable(out.Results, func(i, j int) bool { return out.Results[i].Browser < out.Results[j].Browser })
	return out
}

func matchFilter(filter map[string]bool, name string) bool {
	l := strings.ToLower(name)
	for f := range filter {
		if strings.Contains(l, f) {
			return true
		}
	}
	return false
}

func profileLabel(prof string) string {
	base := filepath.Base(prof)
	parent := filepath.Base(filepath.Dir(prof))
	if parent == "Profiles" || parent == "User Data" {
		return base
	}
	return parent + "/" + base
}
