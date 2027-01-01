package i18n

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"

	_ "modernc.org/sqlite"
)

func TestMessage(t *testing.T) {
	for _, c := range [][3]string{
		{LangPL, "Client created", "Utworzono klienta"},
		{LangEN, "Client created", "Client created"},
		{LangPL, "delete failed: disk full", "nie udało się usunąć: disk full"},
		{LangPL, "3 host(s) enabled; 1 failed", "Włączone hosty: 3; nieudane: 1"},
		{LangPL, "Your route a.example.com lives on a node that went down", "Your route a.example.com lives on a node that went down"},
		{LangPL, "[Hostyt] a.example.com moved to a backup node", "[Hostyt] a.example.com przeniesiono na węzeł zapasowy"},
		{LangPL, "Utworzono klienta", "Utworzono klienta"},
		{LangPL, "", ""},
	} {
		if got := Message(c[0], c[1]); got != c[2] {
			t.Errorf("Message(%q, %q) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
}

func TestRecipientLanguage(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, lang TEXT NOT NULL DEFAULT '');
		INSERT INTO users (id, email) VALUES (1, 'a@example.com')`); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	check := func(step, fallback, want string) {
		t.Helper()
		if got := Recipient(ctx, db, "a@example.com", fallback); got != want {
			t.Errorf("%s: got %q, want %q", step, got, want)
		}
	}
	request := func(cookie, accept string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: "hpg_lang", Value: cookie})
		}
		if accept != "" {
			r.Header.Set("Accept-Language", accept)
		}
		return r
	}
	check("unknown, no request", "", LangEN)
	check("unknown, request", LangPL, LangPL)
	Remember(request("", ""), db, 1)
	check("no preference is not stored", LangPL, LangPL)
	Remember(request("", "pl-PL"), db, 1)
	check("browser fills empty", LangEN, LangPL)
	Remember(request("", "en-US"), db, 1)
	check("browser keeps stored", "", LangPL)
	Remember(request("en", "pl"), db, 1)
	check("cookie replaces", LangPL, LangEN)
}
