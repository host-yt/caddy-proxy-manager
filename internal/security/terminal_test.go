package security

import (
	"strconv"
	"strings"
	"testing"
)

func TestTerminalSafe(t *testing.T) {
	if got, want := TerminalSafe("a\nPASS\tforged\r\x1b[2J"), `a\nPASS\tforged\r\x1b[2J`; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := TerminalSafe("plain café text"); got != "plain café text" {
		t.Errorf("printable text changed: %q", got)
	}
	// C1 CSI, line separator, RTL override, DEL and invalid UTF-8.
	in := "x" + string(rune(0x9b)) + string(rune(0x2028)) + string(rune(0x202e)) + "\x7f\xff"
	got := TerminalSafe(in)
	if i := strings.IndexFunc(got, func(r rune) bool { return !strconv.IsPrint(r) }); i >= 0 {
		t.Errorf("TerminalSafe(%q) = %q still has a non-printable rune at %d", in, got, i)
	}
}
