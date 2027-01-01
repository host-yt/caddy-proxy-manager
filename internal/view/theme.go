package view

import (
	_ "embed"
	"html/template"
)

// Inlined rather than served from /static: it must run before first paint, and
// a cached copy could outlive an upgrade.
//
//go:embed theme.js
var themeJS string

func themeScript() template.JS { return template.JS(themeJS) } //nolint:gosec // embedded at build time, no user input
