package handlers

import (
	"net/url"
	"strings"

	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
)

func appURLFromInstallState(state *installstate.Manager) string {
	if state == nil {
		return ""
	}
	st := state.Get()
	if st.App == nil {
		return ""
	}
	return st.App.URL
}

// nodeScriptCommand only offers downloads from the configured HTTPS panel.
// Restrict curl's redirect protocols too: the script runs as root.
func nodeScriptCommand(panelURL, script, panelFlag string) string {
	u, err := url.Parse(panelURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.ForceQuery || u.RawQuery != "" || strings.Contains(panelURL, "#") {
		return ""
	}
	base := strings.TrimRight(u.String(), "/")
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	return "curl -q -fsSL --proto '=https' --globoff " + quote(base+"/install/"+script) +
		" | sudo bash -s -- " + panelFlag + " " + quote(base)
}
