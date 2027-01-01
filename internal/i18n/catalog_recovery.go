package i18n

// Messages of the "server recover-admin" command.
//
//nolint:gosec,misspell // UI text about passwords, half of it Polish.
func init() {
	register(map[string]string{
		"recover.usage": `Reset the password and second factors of a locked-out administrator.

  recover-admin --list
  recover-admin --email admin@example.com
  recover-admin --email admin@example.com --password-stdin --yes < file

Options:
  --list             list admin and super_admin accounts
  --email ADDRESS    account to recover
  --password-stdin   read the new password from standard input (needs --yes)
  --activate         also enable the account if it is inactive
  --yes              do not ask for confirmation
  --lang en|pl       language of the messages`,
		"recover.flags":          "Invalid option. Never pass a password as an argument, use --password-stdin.",
		"recover.args":           "Unexpected argument. Never pass a password as an argument, use --password-stdin.",
		"recover.mode":           "Use either --list or --email ADDRESS.",
		"recover.lang":           "Unsupported language. Use --lang en or --lang pl.",
		"recover.stdin_yes":      "--password-stdin needs --yes, because standard input carries the password.",
		"recover.stdin_read":     "Could not read the password from standard input.",
		"recover.stdin_line":     "The password must be a single line of at most 1024 bytes.",
		"recover.short":          "The password must have at least %d bytes.",
		"recover.secret":         "APP_SECRET is not set. Run the command inside the panel container.",
		"recover.not_installed":  "The panel is not installed: no finished installation in %s. Finish the setup wizard first.",
		"recover.state":          "Could not read the saved installation state in %s. Check the file and its permissions.",
		"recover.sqlite_missing": "The SQLite database file %s does not exist or cannot be read.",
		"recover.connect":        "Could not connect to the panel database with the saved settings. Check that the database is running and that APP_SECRET has not changed.",
		"recover.plaintext":      "DB_REQUIRE_TLS is on, but the saved database connection does not use TLS.",
		"recover.list_failed":    "Could not list the accounts: %v",
		"recover.confirm":        "This sets a new password for %s, removes its second factors, passkeys and linked sign-ins, revokes its API keys and ends its sessions.\nType the e-mail address to continue: ",
		"recover.cancelled":      "The address does not match. Nothing was changed.",
		"recover.unknown":        "No admin or super_admin account has this e-mail. Nothing was changed. Use --list to see the accounts.",
		"recover.inactive":       "The account is inactive. Nothing was changed. Add --activate to enable it as well.",
		"recover.failed":         "Recovery failed. It is safe to run the command again. Details: %v",
		"recover.done":           "Account %s recovered. API keys revoked: %d.",
		"recover.activated":      "The account was inactive and is active again.",
		"recover.password":       "The new password is on standard output and will not be shown again.",
		"recover.print_failed":   "The password was changed but could not be printed. Run the command again to set another one.",
		"recover.siem":           "The audit entry is saved, but sending it to AUDIT_SIEM_WEBHOOK failed.",
		"recover.change":         "Sign in, change this password on the Users page and set up a second factor again. Restricted admins cannot open that page: run the command again with --password-stdin to choose the password.",
		"recover.exec":           "Run this command with 'docker compose exec'. Docker can keep the output of 'run' containers in its logs.",
		"recover.wait":           "Failed sign-in counters expire within 15 minutes. The panel can use the old 2FA status for up to a minute.",
		"recover.slave":          "Warning: HPG_SLAVE=1, this panel is read-only. Recovery changes the database this instance uses. If the master uses the same database, sign in there to change the password and set up 2FA.",
	}, map[string]string{
		"recover.usage": `Ustawia nowe hasło i usuwa drugi składnik administratora, który stracił dostęp.

  recover-admin --list
  recover-admin --email admin@example.com
  recover-admin --email admin@example.com --password-stdin --yes < plik

Opcje:
  --list             lista kont admin i super_admin
  --email ADRES      konto do odzyskania
  --password-stdin   nowe hasło ze standardowego wejścia (wymaga --yes)
  --activate         włącz też konto, jeśli jest nieaktywne
  --yes              nie pytaj o potwierdzenie
  --lang en|pl       język komunikatów`,
		"recover.flags":          "Nieprawidłowa opcja. Nigdy nie podawaj hasła jako argumentu, użyj --password-stdin.",
		"recover.args":           "Nieoczekiwany argument. Nigdy nie podawaj hasła jako argumentu, użyj --password-stdin.",
		"recover.mode":           "Użyj --list albo --email ADRES.",
		"recover.lang":           "Nieobsługiwany język. Użyj --lang en albo --lang pl.",
		"recover.stdin_yes":      "--password-stdin wymaga --yes, bo standardowym wejściem idzie hasło.",
		"recover.stdin_read":     "Nie udało się odczytać hasła ze standardowego wejścia.",
		"recover.stdin_line":     "Hasło musi być jedną linią o długości do 1024 bajtów.",
		"recover.short":          "Hasło musi mieć co najmniej %d bajtów.",
		"recover.secret":         "Brak APP_SECRET. Uruchom polecenie w kontenerze panelu.",
		"recover.not_installed":  "Panel nie jest zainstalowany: brak ukończonej instalacji w %s. Najpierw dokończ kreator.",
		"recover.state":          "Nie udało się odczytać zapisanego stanu instalacji w %s. Sprawdź plik i jego uprawnienia.",
		"recover.sqlite_missing": "Plik bazy SQLite %s nie istnieje albo nie można go odczytać.",
		"recover.connect":        "Nie udało się połączyć z bazą panelu na zapisanych ustawieniach. Sprawdź, czy baza działa i czy APP_SECRET się nie zmienił.",
		"recover.plaintext":      "DB_REQUIRE_TLS jest włączone, ale zapisane połączenie z bazą nie używa TLS.",
		"recover.list_failed":    "Nie udało się pobrać listy kont: %v",
		"recover.confirm":        "Konto %s dostanie nowe hasło. Znikną jego drugie składniki, klucze dostępu i powiązane logowania, klucze API zostaną unieważnione, a sesje zakończone.\nAby kontynuować, wpisz adres e-mail: ",
		"recover.cancelled":      "Adres się nie zgadza. Nic nie zmieniono.",
		"recover.unknown":        "Żadne konto admin ani super_admin nie ma tego adresu. Nic nie zmieniono. Listę kont pokaże --list.",
		"recover.inactive":       "Konto jest nieaktywne. Nic nie zmieniono. Dodaj --activate, aby je też włączyć.",
		"recover.failed":         "Odzyskiwanie nie powiodło się. Polecenie można bezpiecznie uruchomić ponownie. Szczegóły: %v",
		"recover.done":           "Odzyskano konto %s. Unieważnione klucze API: %d.",
		"recover.activated":      "Konto było nieaktywne i znów jest aktywne.",
		"recover.password":       "Nowe hasło jest na standardowym wyjściu i nie zostanie pokazane ponownie.",
		"recover.print_failed":   "Hasło zmieniono, ale nie udało się go wypisać. Uruchom polecenie jeszcze raz, aby ustawić kolejne.",
		"recover.siem":           "Wpis audytu jest zapisany, ale nie udało się go wysłać na AUDIT_SIEM_WEBHOOK.",
		"recover.change":         "Zaloguj się, zmień to hasło na stronie Użytkownicy i ponownie skonfiguruj drugi składnik. Administrator z ograniczonym dostępem nie otworzy tej strony: uruchom polecenie ponownie z --password-stdin, aby podać własne hasło.",
		"recover.exec":           "Uruchamiaj to polecenie przez 'docker compose exec'. Wyjście kontenerów z 'run' może zostać w logach Dockera.",
		"recover.wait":           "Liczniki nieudanych logowań wygasają w ciągu 15 minut. Panel może przez maksymalnie minutę używać starego stanu 2FA.",
		"recover.slave":          "Uwaga: HPG_SLAVE=1, ten panel jest tylko do odczytu. Odzyskiwanie zmienia bazę, z której korzysta ta instancja. Jeśli instancja główna używa tej samej bazy, zaloguj się tam, aby zmienić hasło i skonfigurować 2FA.",
	})
}
