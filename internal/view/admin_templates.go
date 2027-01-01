package view

import (
	"embed"
	"fmt"
	"html/template"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/i18n"
)

//go:embed admin/*.html.tmpl
var adminFS embed.FS

type AdminTemplates struct {
	t *template.Template
}

// CommonFuncs returns template helper funcs shared by every template set:
//
//	T(lang, key)   → i18n.T (returns key when not translated)
//	flag(cc)       → <img> of a country flag, or "" for anything but a
//	                 two-letter code.
//	icon(name)     → decorative inline SVG from icons.go.
//	tint(v)        → 0-4 for data-tint on .r-avatar.
//	nonceAttr      → emits ` nonce="<n>"` or "" - useful for conditional
//	                 third-party script tags that we don't want to mark
//	                 when the nonce is missing.
func CommonFuncs() template.FuncMap {
	return template.FuncMap{
		// lang is "any" so data without a Lang field falls back to English.
		"T": func(lang any, key string) string {
			l, _ := lang.(string)
			return i18n.T(l, key)
		},
		"pageTitle": func(lang any, title string) string {
			l, _ := lang.(string)
			return i18n.PageTitle(l, title)
		},
		"flag": flag,
		// state turns a stored status value into a label; unknown values pass through.
		"state": func(lang, value any) string {
			l, _ := lang.(string)
			if value == nil {
				return ""
			}
			v := fmt.Sprint(value) // named string types too
			if label := i18n.T(l, "state."+v); label != "state."+v {
				return label
			}
			return v
		},
		"icon":        icon,
		"themeScript": themeScript,
		// tint picks one of the five avatar tints, stable per id or name.
		"tint": func(v any) int {
			n := 0
			for _, r := range fmt.Sprint(v) {
				n = (n*31 + int(r)) % 9973
			}
			return n % 5
		},
		"nonceAttr": func(n string) template.HTMLAttr {
			if n == "" {
				return ""
			}
			return template.HTMLAttr(` nonce="` + n + `"`)
		},
		// firstRune is rune-safe (slice 0 1 breaks on multibyte actors).
		"firstRune": func(s string) string {
			r := []rune(strings.TrimSpace(s))
			if len(r) == 0 {
				return "?"
			}
			return strings.ToUpper(string(r[0]))
		},
		// dict builds a map from k,v pairs so a partial can receive multiple
		// named values: {{template "host_row" (dict "Row" . "CSRF" $.CSRF)}}.
		"dict": func(kv ...any) (map[string]any, error) {
			if len(kv)%2 != 0 {
				return nil, fmt.Errorf("dict: odd arg count")
			}
			m := make(map[string]any, len(kv)/2)
			for i := 0; i < len(kv); i += 2 {
				k, ok := kv[i].(string)
				if !ok {
					return nil, fmt.Errorf("dict: non-string key")
				}
				m[k] = kv[i+1]
			}
			return m, nil
		},
		"slice": func(v ...any) []any { return v },
		// splitStr splits a string by sep; used to render scope pills in templates.
		"splitStr": strings.Split,
		// trimStr trims whitespace from a string; used alongside splitStr.
		"trimStr": strings.TrimSpace,
		// divf divides two int64 values and returns float64; used for byte formatting.
		"divf": func(a, b int64) float64 {
			if b == 0 {
				return 0
			}
			return float64(a) / float64(b)
		},
		// mulf multiplies two float64 values; used to format percentages.
		"mulf": func(a, b float64) float64 { return a * b },
		// add sums two ints; used in templates for running totals.
		"add": func(a, b int) int { return a + b },
		// hasPrefix reports whether s starts with prefix.
		"hasPrefix": strings.HasPrefix,
		// localTime formats t in HPG_DISPLAY_TZ; not TZ, which would shift time.Local for DB/bucket code.
		"localTime": LocalTime,
		// formatBytes converts a byte count to a human-readable string.
		"formatBytes": func(n int64) string {
			if n == 0 {
				return "0 B"
			}
			if n < 1024 {
				return fmt.Sprintf("%d B", n)
			}
			if n < 1024*1024 {
				return fmt.Sprintf("%.1f KB", float64(n)/1024)
			}
			if n < 1024*1024*1024 {
				return fmt.Sprintf("%.1f MB", float64(n)/1024/1024)
			}
			return fmt.Sprintf("%.2f GB", float64(n)/1024/1024/1024)
		},
	}
}

// flag mirrors window.hpgFlag in flags.js; keep the markup in sync. The strict
// A-Z check is what makes returning template.HTML safe.
func flag(cc string) template.HTML {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
		return ""
	}
	return template.HTML(`<img class="hpg-flag" src="/static/img/flags/` + cc + `.svg" alt="" loading="lazy" width="18" height="12">`)
}

func LoadAdminTemplates() (*AdminTemplates, error) {
	t, err := template.New("").Funcs(CommonFuncs()).ParseFS(adminFS, "admin/*.html.tmpl")
	if err != nil {
		return nil, fmt.Errorf("parse admin templates: %w", err)
	}
	return &AdminTemplates{t: t}, nil
}

// Render runs `layout.html.tmpl` with the named page partial injected.
func (at *AdminTemplates) Render(w io.Writer, page string, data any) error {
	return at.t.ExecuteTemplate(w, "layout.html.tmpl", map[string]any{
		"Page": page,
		"Data": data,
	})
}

// displayLoc is the zone log/event timestamps are shown in; invalid or empty = UTC.
// Lazy so env loaded from .env after package init still applies.
var displayLoc = sync.OnceValue(func() *time.Location {
	if l, err := time.LoadLocation(os.Getenv("HPG_DISPLAY_TZ")); err == nil {
		return l
	}
	return time.UTC
})

// LocalTime formats t in the display zone; shared by templates and JSON feeds.
func LocalTime(t time.Time, layout string) string { return t.In(displayLoc()).Format(layout) }

// DisplayLocation is the HPG_DISPLAY_TZ zone (UTC when unset/invalid).
func DisplayLocation() *time.Location { return displayLoc() }
