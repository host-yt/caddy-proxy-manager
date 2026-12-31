package handlers

import "strconv"

// hostSummary is the one status badge of a row in the Hosts list. The row's
// details panel lists every signal it was picked from.
type hostSummary struct {
	Label string // i18n key
	Tone  string // r-pill-<tone>
	Note  string // extra text after the label, already formatted
}

// Summary picks the worst signal of a host. A disabled host serves nothing, so
// nothing else about it matters; "active" is green only when the serving nodes
// confirmed the current configuration.
func (r hostRow) Summary() hostSummary {
	days := hostSummary{Label: "hosts.s_cert_ends", Note: strconv.Itoa(r.CertDaysLeft) + " d"}
	apply := ""
	if r.CompileStatus == "ok" {
		apply = r.ApplyState
	}
	switch {
	case r.Health == "disabled":
		return hostSummary{Label: "hosts.s_disabled", Tone: "neutral"}
	case r.Health == "failed":
		return hostSummary{Label: "hosts.s_failed", Tone: "danger"}
	case r.CompileStatus == "quarantined":
		return hostSummary{Label: "hosts.s_quarantined", Tone: "danger"}
	case r.CompileStatus == "denied", r.CompileStatus == "target_rejected":
		return hostSummary{Label: "hosts.s_rejected", Tone: "danger"}
	case apply == "failed":
		return hostSummary{Label: "hosts.s_push_failed", Tone: "danger"}
	case r.CertDaysLeft >= 0 && r.CertDaysLeft <= 7:
		days.Tone = "danger"
		return days
	case r.MaintenanceMode:
		return hostSummary{Label: "hosts.s_maintenance", Tone: "warning"}
	case r.Health == "pending_dns":
		return hostSummary{Label: "hosts.s_pending_dns", Tone: "warning"}
	case r.Health == "dns_ok":
		return hostSummary{Label: "hosts.s_dns_ok", Tone: "info"}
	case r.Health == "pending_ssl":
		return hostSummary{Label: "hosts.s_pending_ssl", Tone: "info"}
	case r.CompileStatus == "not_emitted":
		return hostSummary{Label: "hosts.s_not_emitted", Tone: "warning"}
	case apply == "pending":
		return hostSummary{Label: "hosts.s_publishing", Tone: "warning"}
	case r.CertDaysLeft >= 0 && r.CertDaysLeft <= 30:
		days.Tone = "warning"
		return days
	case apply == "applied":
		return hostSummary{Label: "hosts.s_active", Tone: "success"}
	default:
		return hostSummary{Label: "hosts.s_unconfirmed", Tone: "neutral"}
	}
}

// ManyErrors marks an error count worth a look: over 5% of the requests.
func (r hostRow) ManyErrors() bool { return r.Err24h*20 > r.Req24h }
