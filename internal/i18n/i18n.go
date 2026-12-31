// Package i18n is a small message-catalog helper used by templates. It
// keeps two static maps (en + pl) and falls back to the key itself when a
// translation is missing. Selection comes from:
//
//  1. URL query ?lang=pl (sets cookie, redirects to clean URL).
//  2. Cookie hpg_lang.
//  3. Accept-Language header first match (en/pl only).
//  4. Default: en.
//
// Templates call `{{T .Lang "login.title"}}`. Adding a language = adding a
// new map. The catalog is intentionally tiny; we localise prominent labels
// + error strings only. Long-form copy (legal docs, customer docs) lives
// in DB or markdown files served separately.
package i18n

import (
	"net/http"
	"strings"
)

const (
	LangEN = "en"
	LangPL = "pl"
)

var supported = map[string]bool{LangEN: true, LangPL: true}

// Catalog: key → per-lang text. Missing key falls back to the key itself.
var catalog = map[string]map[string]string{
	LangEN: {
		"nav.dashboard":        "Dashboard",
		"nav.routes":           "Routes",
		"nav.services":         "Services",
		"nav.clients":          "Clients",
		"client.ai_chat":       "AI chat access",
		"common.enabled":       "Enabled",
		"common.disabled":      "Disabled",
		"chat.daily":           "Daily messages per client user (UTC)",
		"chat.daily_hint":      "Leave blank or enter 0 for unlimited messages. Each user can have one reply in progress at a time.",
		"chat.disabled":        "AI chat is disabled for this client.",
		"chat.busy":            "A reply is already in progress.",
		"chat.limit":           "Daily chat limit reached. Try again after midnight UTC.",
		"chat.unavailable":     "AI chat is temporarily unavailable.",
		"chat.invalid_limit":   "Enter a whole number from 0 to 2147483647.",
		"chat.sessions_full":   "Delete an old conversation before starting another.",
		"chat.thread_full":     "Conversation full. Start a new conversation.",
		"chat.too_long":        "Messages are limited to 16 KiB.",
		"nav.plans":            "Plans",
		"streams.web_ports":    "80/443: only RDP (TCP), or UDP with match mode Any (super admin only).",
		"streams.wg_hint":      "WireGuard: UDP on 443 or 80. Use a DNS-only (grey cloud) record and set PersistentKeepalive = 25. One server per port.",
		"streams.reserved":     "Ports 80 and 443 belong to HTTP/HTTPS: only RDP (TCP) or a plain UDP stream can use them; 2019 is reserved for admin.",
		"cf.badge":             "Behind Cloudflare",
		"cf.ssl":               "Set Cloudflare SSL/TLS mode to Full (strict). Never use Flexible.",
		"cf.trust_off":         "Cloudflare client IPs are not trusted, so rate limits and IP rules see Cloudflare addresses.",
		"cf.trust_link":        "Open setting",
		"nav.nodes":            "Caddy nodes",
		"nav.users":            "Users",
		"nav.api_keys":         "API keys",
		"apikeys.last_used_ip": "Last IP",
		"apikeys.scopes":       "Scopes",
		"apikeys.auth_failure": "Auth failure",
		"nav.audit":            "Audit log",
		"nav.backups":          "Backups",
		"nav.settings":         "Settings",
		"nav.signout":          "Sign out",
		"login.title":          "Sign in",
		"login.email":          "Email",
		"login.password":       "Password",
		"login.submit":         "Sign in",
		"login.forgot":         "Forgot password",
		"err.bad_login":        "Invalid email or password.",
		"err.captcha":          "Captcha verification failed.",
		"err.too_many":         "Too many failed attempts. Try again later.",
		"route.new":            "New route",
		"route.domain":         "Domain",
		"route.port":           "Upstream port",
		"route.verify_dns":     "Verify DNS",
		"route.delete":         "Delete",
		"backup.run_now":       "Run now",
		"backup.test":          "Test",
		"backup.delete":        "Delete",
		"common.save":          "Save",
		"common.cancel":        "Cancel",
		"common.delete":        "Delete",
		"common.confirm":       "Confirm",
	},
	LangPL: {
		"streams.web_ports":    "80/443: tylko RDP (TCP) albo UDP w trybie dopasowania Any (tylko super admin).",
		"streams.wg_hint":      "WireGuard: UDP na 443 lub 80. Użyj rekordu DNS-only (szara chmurka) i ustaw PersistentKeepalive = 25. Jeden serwer na port.",
		"streams.reserved":     "Porty 80 i 443 należą do HTTP/HTTPS: może z nich korzystać tylko RDP (TCP) albo zwykły strumień UDP; 2019 jest zarezerwowany dla admina.",
		"cf.badge":             "Za Cloudflare",
		"cf.ssl":               "Ustaw w Cloudflare tryb SSL/TLS Full (strict). Nigdy Flexible.",
		"cf.trust_off":         "Adresy klientów z Cloudflare nie są zaufane, więc limity i reguły IP widzą adresy Cloudflare.",
		"cf.trust_link":        "Otwórz ustawienie",
		"nav.dashboard":        "Pulpit",
		"nav.routes":           "Trasy",
		"nav.services":         "Usługi",
		"nav.clients":          "Klienci",
		"client.ai_chat":       "Dostęp do czatu AI",
		"common.enabled":       "Włączony",
		"common.disabled":      "Wyłączony",
		"chat.daily":           "Dzienny limit wiadomości na użytkownika klienta (UTC)",
		"chat.daily_hint":      "Pozostaw pole puste lub wpisz 0, aby nie ograniczać liczby wiadomości. Każdy użytkownik może czekać tylko na jedną odpowiedź naraz.",
		"chat.disabled":        "Czat AI jest wyłączony dla tego klienta.",
		"chat.busy":            "Trwa już generowanie odpowiedzi.",
		"chat.limit":           "Osiągnięto dzienny limit wiadomości. Spróbuj ponownie po północy czasu UTC.",
		"chat.unavailable":     "Czat AI jest tymczasowo niedostępny.",
		"chat.invalid_limit":   "Wpisz liczbę całkowitą od 0 do 2147483647.",
		"chat.sessions_full":   "Usuń starą rozmowę przed rozpoczęciem nowej.",
		"chat.thread_full":     "Osiągnięto limit wiadomości w tej rozmowie. Rozpocznij nową rozmowę.",
		"chat.too_long":        "Wiadomość może mieć maksymalnie 16 KiB.",
		"nav.plans":            "Plany",
		"nav.nodes":            "Węzły Caddy",
		"nav.users":            "Użytkownicy",
		"nav.api_keys":         "Klucze API",
		"apikeys.last_used_ip": "Ostatnie IP",
		"apikeys.scopes":       "Zakresy",
		"apikeys.auth_failure": "Błąd uwierzytelnienia",
		"nav.audit":            "Dziennik audytu",
		"nav.backups":          "Kopie zapasowe",
		"nav.settings":         "Ustawienia",
		"nav.signout":          "Wyloguj",
		"login.title":          "Zaloguj się",
		"login.email":          "Email",
		"login.password":       "Hasło",
		"login.submit":         "Zaloguj się",
		"login.forgot":         "Zapomniałem hasła",
		"err.bad_login":        "Nieprawidłowy email lub hasło.",
		"err.captcha":          "Weryfikacja Captcha nie powiodła się.",
		"err.too_many":         "Zbyt wiele nieudanych prób. Spróbuj później.",
		"route.new":            "Nowa trasa",
		"route.domain":         "Domena",
		"route.port":           "Port backendu",
		"route.verify_dns":     "Sprawdź DNS",
		"route.delete":         "Usuń",
		"backup.run_now":       "Uruchom teraz",
		"backup.test":          "Testuj",
		"backup.delete":        "Usuń",
		"common.save":          "Zapisz",
		"common.cancel":        "Anuluj",
		"common.delete":        "Usuń",
		"common.confirm":       "Potwierdź",
	},
}

// register merges an area's strings into the catalog. Call it from init() in
// catalog_<area>.go. A duplicate key panics so two areas cannot silently
// overwrite each other.
func register(en, pl map[string]string) {
	for lang, m := range map[string]map[string]string{LangEN: en, LangPL: pl} {
		for k, v := range m {
			if _, dup := catalog[lang][k]; dup {
				panic("i18n: duplicate key " + lang + "/" + k)
			}
			catalog[lang][k] = v
		}
	}
}

// T translates `key` into the given language. Falls back to en, then key.
func T(lang, key string) string {
	if m, ok := catalog[lang]; ok {
		if v, ok := m[key]; ok {
			return v
		}
	}
	if v, ok := catalog[LangEN][key]; ok {
		return v
	}
	return key
}

// LangFromRequest returns the selected language using the rules described
// in the package doc.
func LangFromRequest(r *http.Request) string {
	if r == nil {
		return LangEN
	}
	if q := strings.ToLower(r.URL.Query().Get("lang")); supported[q] {
		return q
	}
	if c, err := r.Cookie("hpg_lang"); err == nil && supported[c.Value] {
		return c.Value
	}
	for _, part := range strings.Split(r.Header.Get("Accept-Language"), ",") {
		code := strings.ToLower(strings.SplitN(strings.TrimSpace(part), ";", 2)[0])
		if i := strings.IndexByte(code, '-'); i > 0 {
			code = code[:i]
		}
		if supported[code] {
			return code
		}
	}
	return LangEN
}

// SetLangCookie writes the chosen language as a year-long cookie. Caller
// is responsible for redirecting / re-rendering after.
func SetLangCookie(w http.ResponseWriter, r *http.Request, lang string) {
	if !supported[lang] {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "hpg_lang",
		Value:    lang,
		Path:     "/",
		HttpOnly: false,
		Secure:   r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   365 * 24 * 3600,
	})
}
