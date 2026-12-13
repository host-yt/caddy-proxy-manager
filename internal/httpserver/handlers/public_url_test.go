package handlers

import (
	"strings"
	"testing"
)

func TestNodeScriptCommandRequiresHTTPS(t *testing.T) {
	for _, panel := range []string{"", "http://panel.example.com", "//panel.example.com", "https:///panel"} {
		if got := nodeScriptCommand(panel, "node-psk.sh", "--panel"); got != "" {
			t.Errorf("offered a rekey command for %q: %s", panel, got)
		}
	}

	for _, tc := range []struct{ script, flag string }{
		{"node.sh", "--manager"},
		{"node-psk.sh", "--panel"},
	} {
		command := nodeScriptCommand("https://panel.example.com:8443/", tc.script, tc.flag)
		for _, required := range []string{
			"--proto '=https'",
			"'https://panel.example.com:8443/install/" + tc.script + "'",
			tc.flag + " 'https://panel.example.com:8443'",
		} {
			if !strings.Contains(command, required) {
				t.Errorf("%s command missing %q: %q", tc.script, required, command)
			}
		}
	}
}
