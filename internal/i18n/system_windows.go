package i18n

import (
	"strings"

	"golang.org/x/sys/windows"
)

func systemLanguage() string {
	l, err := windows.GetUserPreferredUILanguages(windows.MUI_LANGUAGE_NAME)
	if err != nil {
		return ""
	}
	return strings.Join(l, ",")
}
