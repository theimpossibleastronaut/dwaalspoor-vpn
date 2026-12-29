// Package i18n has the translations of the CLI and the GUI. One JSON file per
// language with the same keys: adding a language means adding a file.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
)

//go:embed lang/*.json
var files embed.FS

var (
	Languages = []string{"en", "nl", "de"}
	tables    = map[string]map[string]string{}
	current   = "en"
)

func init() {
	for _, l := range Languages {
		b, err := files.ReadFile("lang/" + l + ".json")
		if err != nil {
			panic(err)
		}
		m := map[string]string{}
		if err := json.Unmarshal(b, &m); err != nil {
			panic(l + ".json: " + err.Error())
		}
		tables[l] = m
	}
}

// Detect finds the language of the user: setting, environment, system.
func Detect(setting string) string {
	for _, v := range []string{setting, os.Getenv("DWAALSPOOR_LANG"), os.Getenv("LC_ALL"), os.Getenv("LC_MESSAGES"), os.Getenv("LANG"), systemLanguage()} {
		v = strings.ToLower(v)
		if len(v) >= 2 && slices.Contains(Languages, v[:2]) {
			return v[:2]
		}
	}
	return "en"
}

func Use(lang string) {
	if tables[lang] != nil {
		current = lang
	}
}
func Current() string { return current }

func Table(lang string) map[string]string {
	if t := tables[lang]; t != nil {
		return t
	}
	return tables["en"]
}

// T translates a key. Missing translations fall back to English.
func T(key string, a ...any) string {
	s, ok := tables[current][key]
	if !ok {
		if s, ok = tables["en"][key]; !ok {
			return key
		}
	}
	if len(a) > 0 {
		return fmt.Sprintf(s, a...)
	}
	return s
}

// Error translates an error message from the node, when it is a known one. The
// English text is the key, so the packages that make errors need no languages.
func Error(lang, text string) string {
	first, rest, more := strings.Cut(text, "\n") // the lines after it are details from elsewhere
	for k, v := range tables["en"] {
		if v == first && strings.HasPrefix(k, "err.") {
			if more {
				return Table(lang)[k] + "\n" + rest
			}
			return Table(lang)[k]
		}
	}
	return text
}
