package security

import (
	"strconv"
	"strings"
)

// TerminalSafe escapes every non-printable rune (CR, LF, TAB, ESC, C1 controls,
// bidi overrides, ...) as its Go escape sequence, so text that came from a
// peer, a node or a tenant stays one inert field when printed to an operator's
// terminal or a tabwriter table. Printable text is kept as is; invalid UTF-8
// becomes U+FFFD.
func TerminalSafe(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strconv.IsPrint(r) {
			b.WriteRune(r)
			continue
		}
		q := strconv.QuoteRune(r)
		b.WriteString(q[1 : len(q)-1])
	}
	return b.String()
}
