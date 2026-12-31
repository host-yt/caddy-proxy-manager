package handlers

import "testing"

func TestHostRowSummary(t *testing.T) {
	ok := hostRow{Health: "active", CompileStatus: "ok", ApplyState: "applied", CertDaysLeft: -1}
	with := func(f func(*hostRow)) hostRow { r := ok; f(&r); return r }
	for _, tc := range []struct {
		name, label, tone string
		row               hostRow
	}{
		{"confirmed", "hosts.s_active", "success", ok},
		{"disabled beats errors", "hosts.s_disabled", "neutral", with(func(r *hostRow) { r.Health = "disabled"; r.CompileStatus = "denied" })},
		{"active but push failed", "hosts.s_push_failed", "danger", with(func(r *hostRow) { r.ApplyState = "failed" })},
		{"stale apply state of a quarantined host", "hosts.s_quarantined", "danger", with(func(r *hostRow) { r.CompileStatus = "quarantined" })},
		{"certificate ends today", "hosts.s_cert_ends", "danger", with(func(r *hostRow) { r.CertDaysLeft = 0 })},
		{"certificate ends this month", "hosts.s_cert_ends", "warning", with(func(r *hostRow) { r.CertDaysLeft = 30 })},
		{"never compiled is not green", "hosts.s_unconfirmed", "neutral", with(func(r *hostRow) { r.CompileStatus = "" })},
		{"no node is not green", "hosts.s_unconfirmed", "neutral", with(func(r *hostRow) { r.ApplyState = "" })},
	} {
		if got := tc.row.Summary(); got.Label != tc.label || got.Tone != tc.tone {
			t.Errorf("%s: got %s/%s, want %s/%s", tc.name, got.Label, got.Tone, tc.label, tc.tone)
		}
	}
}
