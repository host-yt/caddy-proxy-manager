package handlers

import (
	"errors"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/i18n"
)

// newPasswordError returns the message for a password that may not be set,
// or "" when it is acceptable.
func newPasswordError(lang, password string) string {
	err := auth.CheckNewPassword(password)
	switch {
	case err == nil:
		return ""
	case errors.Is(err, auth.ErrPasswordCommon):
		return i18n.T(lang, "password.common")
	default:
		return i18n.T(lang, "password.short")
	}
}

// apiPasswordError is newPasswordError for JSON clients, naming the field.
func apiPasswordError(field, password string) string {
	err := auth.CheckNewPassword(password)
	switch {
	case err == nil:
		return ""
	case errors.Is(err, auth.ErrPasswordCommon):
		return field + " is too common, choose another one"
	default:
		return field + " must be >= 12 characters"
	}
}
