package handlers

import (
	"net/url"
	"strings"
	"testing"
)

func TestBrandingWriteFailureRollsBack(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := limitedAdminHandlers(db)
	packageExec(t, db, `CREATE TRIGGER reject_tagline BEFORE INSERT ON settings
		WHEN NEW.key = 'branding.tagline' BEGIN SELECT RAISE(ABORT, 'write failed'); END`)
	rec := packagePost(h.BrandingSave, platformSess, "", url.Values{"brand_name": {"Replacement"}})
	if loc := rec.Header().Get("Location"); !strings.Contains(loc, "err=") || strings.Contains(loc, "flash=") {
		t.Fatalf("expected save failure, got %q", loc)
	}
	if countRows(t, db, "SELECT COUNT(*) FROM settings WHERE key='branding.brand_name' AND value='Replacement'") != 0 {
		t.Fatal("partial branding change persisted")
	}
}

func TestAISettingsFailurePreservesProvider(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := limitedAdminHandlers(db)
	packageExec(t, db, `CREATE TRIGGER reject_clear BEFORE INSERT ON settings
		WHEN NEW.key = 'ai.openai_key_enc' BEGIN SELECT RAISE(ABORT, 'write failed'); END`)
	rec := packagePost(h.SettingsAI, platformSess, "", url.Values{
		"default_provider": {"openai"}, "clear_openai": {"1"},
	})
	if !strings.Contains(rec.Header().Get("Location"), "err=") {
		t.Fatal("expected save failure")
	}
	if countRows(t, db, "SELECT COUNT(*) FROM settings WHERE key='ai.default_provider' AND value='openai'") != 0 {
		t.Fatal("provider changed despite failed key clear")
	}
}

func TestCustomFieldReorderRollbackAndFlash(t *testing.T) {
	db := mtlsTLSEditDB(t)
	h := limitedAdminHandlers(db)
	packageExec(t, db, `INSERT INTO custom_field_defs (id, entity_type, field_key, label, field_type, sort_order)
		VALUES (1, 'client', 'site', 'Site', 'text', 1), (2, 'client', 'team', 'Team', 'text', 2)`)
	packageExec(t, db, `CREATE TRIGGER reject_order BEFORE UPDATE ON custom_field_defs
		WHEN OLD.id = 1 BEGIN SELECT RAISE(ABORT, 'write failed'); END`)
	rec := packagePost(h.CustomFieldReorder, platformSess, "", url.Values{"ids[]": {"2", "1"}})
	loc, err := rec.Result().Location()
	if err != nil || loc.Fragment != "customfields" || loc.Query().Get("err") == "" || loc.Query().Get("flash") != "" {
		t.Fatalf("expected error before fragment, got %q", rec.Header().Get("Location"))
	}
	if countRows(t, db, "SELECT COUNT(*) FROM custom_field_defs WHERE id=2 AND sort_order=2") != 1 {
		t.Fatal("first update persisted")
	}
}
