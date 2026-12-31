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
		"login.expired":        "Your login form expired. Please try again.",
		"login.required":       "Email and password are required.",
		"login.long_email":     "Email too long.",
		"login.busy":           "Sign-in is busy. Please try again.",
		"login.disabled":       "Account is disabled.",
		"login.sso":            "Password login disabled - use SSO.",
		"login.session":        "Could not create session.",
		"login.challenge":      "Could not start 2FA challenge.",
		"portal.expired":       "Session expired. Please try again.",
		"portal.denied":        "Your account is not authorized for this application.",
		"err.db":               "Database not configured.",
		"err.server":           "Server error.",
		"err.unavailable":      "Service unavailable.",
		"forgot.required":      "Email required.",
		"forgot.unavailable":   "Server unavailable.",
		"forgot.busy":          "Email delivery is busy. Please try again in 30 seconds.",
		"forgot.sent":          "If that email exists, a reset link is on its way.",
		"forgot.verify":        "If your account needs verification, check your email for a link.",
		"reset.subject":        "Reset your Hostyt Proxy password",
		"reset.required":       "All fields required.",
		"reset.mismatch":       "Passwords do not match.",
		"reset.short":          "Min 12 characters.",
		"reset.invalid":        "Reset link invalid or expired.",
		"reset.disabled":       "Password login is disabled. Use SSO or a passkey, or contact your administrator.",
		"reset.done":           "Password updated. Passkeys and linked sign-ins were removed. Add them again in your account settings. Please sign in.",
		"otp.subject":          "%s - your verification code: %s",
		"otp.login_title":      "Sign-in verification code",
		"otp.login_intro":      "Someone (hopefully you) is signing in to your account.",
		"otp.setup_title":      "Email 2FA setup code",
		"otp.setup_intro":      "To activate Email two-factor authentication, enter this code in the panel.",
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
		"login.expired":        "Formularz logowania wygasł. Spróbuj ponownie.",
		"login.required":       "Podaj adres e-mail i hasło.",
		"login.long_email":     "Adres e-mail jest za długi.",
		"login.busy":           "Logowanie jest chwilowo niedostępne. Spróbuj ponownie.",
		"login.disabled":       "Konto jest wyłączone.",
		"login.sso":            "Logowanie hasłem jest wyłączone. Użyj SSO.",
		"login.session":        "Nie udało się utworzyć sesji.",
		"login.challenge":      "Nie udało się rozpocząć weryfikacji dwuetapowej.",
		"portal.expired":       "Sesja wygasła. Spróbuj ponownie.",
		"portal.denied":        "Twoje konto nie ma dostępu do tej aplikacji.",
		"err.db":               "Baza danych nie jest skonfigurowana.",
		"err.server":           "Błąd serwera.",
		"err.unavailable":      "Usługa jest niedostępna.",
		"forgot.required":      "Podaj adres e-mail.",
		"forgot.unavailable":   "Serwer jest niedostępny.",
		"forgot.busy":          "Wysyłka wiadomości jest chwilowo niedostępna. Spróbuj ponownie za 30 sekund.",
		"forgot.sent":          "Jeśli istnieje konto z tym adresem e-mail, otrzymasz link do resetowania hasła.",
		"forgot.verify":        "Jeśli Twoje konto wymaga weryfikacji, sprawdź pocztę i kliknij link w wiadomości.",
		"reset.subject":        "Zresetuj hasło do Hostyt Proxy",
		"reset.required":       "Wypełnij wszystkie pola.",
		"reset.mismatch":       "Hasła nie są takie same.",
		"reset.short":          "Hasło musi mieć co najmniej 12 znaków.",
		"reset.invalid":        "Link do resetowania hasła jest nieprawidłowy lub wygasł.",
		"reset.disabled":       "Logowanie hasłem jest wyłączone. Użyj SSO lub klucza dostępu albo skontaktuj się z administratorem.",
		"reset.done":           "Hasło zostało zmienione. Usunięto klucze dostępu i powiązane metody logowania. Dodaj je ponownie w ustawieniach konta. Zaloguj się.",
		"otp.subject":          "%s - Twój kod weryfikacyjny: %s",
		"otp.login_title":      "Kod weryfikacyjny do logowania",
		"otp.login_intro":      "Ktoś próbuje zalogować się na Twoje konto. Jeśli to nie Ty, nie udostępniaj nikomu tego kodu.",
		"otp.setup_title":      "Kod do włączenia weryfikacji dwuetapowej przez e-mail",
		"otp.setup_intro":      "Aby włączyć weryfikację dwuetapową przez e-mail, wpisz ten kod w panelu.",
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
