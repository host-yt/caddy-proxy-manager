package middleware

import (
	"bytes"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

var errorPageTmpl = template.Must(template.New("error").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title><link rel="stylesheet" href="/static/css/tailwind.css"></head>
<body class="min-h-screen flex items-center justify-center p-6">
<main class="r-card max-w-md w-full space-y-4">
<p class="t-eyebrow">Error {{.Status}}</p><h1 class="t-h2">{{.Title}}</h1>
<p class="t-body">{{.Message}}</p>
<p class="flex gap-2"><a class="r-btn-primary" href="{{.Back}}">Go back</a> <a class="r-btn-secondary" href="{{.Home}}">Start page</a></p>
</main></body></html>`))

// ErrorPage turns the bare text of http.Error into a page with a way back when
// a person navigated to it. Status codes stay, and scripts, downloads and
// streams (no text/html in Accept) get the original response.
func ErrorPage(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Accept"), "text/html") {
			next.ServeHTTP(w, r)
			return
		}
		ew := &errorPageWriter{ResponseWriter: w}
		next.ServeHTTP(ew, r)
		if ew.held {
			ew.renderPage(r)
		}
	})
}

type errorPageWriter struct {
	http.ResponseWriter
	wrote  bool
	held   bool
	status int
	text   bytes.Buffer
}

func (w *errorPageWriter) WriteHeader(code int) {
	if w.wrote {
		return
	}
	if code >= 200 {
		w.wrote = true
	}
	if code >= 400 && strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
		w.held, w.status = true, code
		return
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *errorPageWriter) Write(b []byte) (int, error) {
	if w.held {
		// http.Error texts are one line; the cap only guards against misuse.
		if room := 1024 - w.text.Len(); room > 0 {
			w.text.Write(b[:min(room, len(b))])
		}
		return len(b), nil
	}
	w.wrote = true
	return w.ResponseWriter.Write(b)
}

func (w *errorPageWriter) Flush() {
	if w.held {
		return
	}
	w.wrote = true
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

// Unwrap lets http.ResponseController reach the connection.
func (w *errorPageWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *errorPageWriter) renderPage(r *http.Request) {
	home := "/"
	if sess := SessionFromContext(r.Context()); sess != nil {
		if own := RoleHome(sess.Role); own != "" {
			home = own
		}
	}
	back := home
	if ref, err := url.Parse(r.Referer()); err == nil && ref.Host == r.Host && ref.Path != r.URL.Path && strings.HasPrefix(ref.Path, "/") && !strings.HasPrefix(ref.RequestURI(), "//") {
		back = ref.RequestURI()
	}
	title := http.StatusText(w.status)
	msg := strings.TrimSpace(w.text.String())
	if w.status == http.StatusForbidden {
		title = "No access"
		if msg == "" || msg == "forbidden" {
			msg = "Your account is not allowed to open this page or do this."
		}
	}
	if title == "" {
		title = "Error " + strconv.Itoa(w.status)
	}
	var page bytes.Buffer
	if err := errorPageTmpl.Execute(&page, map[string]any{
		"Status": w.status, "Title": title, "Message": msg, "Back": back, "Home": home,
	}); err != nil {
		page.Reset()
		page.WriteString(template.HTMLEscapeString(msg))
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Del("Content-Length")
	w.ResponseWriter.WriteHeader(w.status)
	_, _ = w.ResponseWriter.Write(page.Bytes())
}
