package i18n

func init() {
	register(map[string]string{
		"legal.intro_a":     "Documents below are served publicly at",
		"legal.intro_b":     "Customers see them rendered as plain text; markdown is preserved as written.",
		"legal.view_public": "view public",
		"legal.updated":     "updated",
		"legal.title":       "Title",
		"legal.body":        "Body (markdown/plaintext)",
	}, map[string]string{
		"legal.intro_a":     "Poniższe dokumenty są publicznie dostępne pod adresem",
		"legal.intro_b":     "Klienci widzą je jako zwykły tekst; markdown jest zachowany tak, jak wpisano.",
		"legal.view_public": "zobacz publicznie",
		"legal.updated":     "zaktualizowano",
		"legal.title":       "Tytuł",
		"legal.body":        "Treść (markdown/zwykły tekst)",
	})
	register(map[string]string{
		"deploy.current_mode":    "Current deployment mode",
		"deploy.active":          "Active",
		"deploy.ui_mode":         "UI mode",
		"deploy.tenant_mode":     "Tenant mode",
		"deploy.rbac_mode":       "RBAC mode",
		"deploy.sqlite_note":     "SQLite is not wired yet, so MySQL/MariaDB is the only available database regardless of a profile's recommendation. Lower profiles still recommend SQLite for when it lands.",
		"deploy.current":         "Current",
		"deploy.upgrade":         "Upgrade",
		"deploy.downgrade":       "Downgrade",
		"deploy.recommended_db":  "Recommended DB:",
		"deploy.required":        "required",
		"deploy.confirm_a":       "I understand that picking a lower (downgrade) profile",
		"deploy.hides":           "hides",
		"deploy.confirm_b":       "its extra modules. No data is deleted - it is only hidden until you switch back.",
		"deploy.switch":          "Switch deployment mode",
		"deploy.readonly":        "Read-only view. Only a super admin can change the deployment mode.",
	}, map[string]string{
		"deploy.current_mode":    "Obecny tryb wdrożenia",
		"deploy.active":          "Aktywny",
		"deploy.ui_mode":         "Tryb interfejsu",
		"deploy.tenant_mode":     "Tryb najemców",
		"deploy.rbac_mode":       "Tryb RBAC",
		"deploy.sqlite_note":     "SQLite nie jest jeszcze podłączony, więc MySQL/MariaDB to jedyna dostępna baza, niezależnie od zalecenia profilu. Niższe profile nadal zalecają SQLite na czas, gdy trafi do aplikacji.",
		"deploy.current":         "Obecny",
		"deploy.upgrade":         "Ulepszenie",
		"deploy.downgrade":       "Obniżenie",
		"deploy.recommended_db":  "Zalecana baza:",
		"deploy.required":        "wymagane",
		"deploy.confirm_a":       "Rozumiem, że wybór niższego profilu (obniżenie)",
		"deploy.hides":           "ukrywa",
		"deploy.confirm_b":       "jego dodatkowe moduły. Żadne dane nie są usuwane - są tylko ukryte, dopóki nie wrócisz do wyższego profilu.",
		"deploy.switch":          "Przełącz tryb wdrożenia",
		"deploy.readonly":        "Widok tylko do odczytu. Tryb wdrożenia może zmienić wyłącznie super administrator.",
	})
}
