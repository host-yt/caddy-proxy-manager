package i18n

import (
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Handlers write flash and e-mail text in English; Message translates it where
// the reader's language is known. An entry may hold "%s" for dynamic parts.
const msgPrefix = "msg."

func init() {
	en, pl := map[string]string{}, map[string]string{}
	for _, m := range messages {
		en[msgPrefix+m[0]], pl[msgPrefix+m[0]] = m[0], m[1]
	}
	register(en, pl)
}

type messagePattern struct {
	re      *regexp.Regexp
	key     string
	literal int
}

var messagePatterns = sync.OnceValue(func() []messagePattern {
	var out []messagePattern
	for key, en := range catalog[LangEN] {
		if !strings.HasPrefix(key, msgPrefix) || !strings.Contains(en, "%s") {
			continue
		}
		parts := strings.Split(en, "%s")
		literal := 0
		for i, p := range parts {
			literal += len(p)
			parts[i] = regexp.QuoteMeta(p)
		}
		out = append(out, messagePattern{regexp.MustCompile(`(?s)^` + strings.Join(parts, `(.*?)`) + `$`), key, literal})
	}
	// Most specific first.
	sort.Slice(out, func(i, j int) bool {
		if out[i].literal != out[j].literal {
			return out[i].literal > out[j].literal
		}
		return out[i].key < out[j].key
	})
	return out
})

// Message returns english in lang, or unchanged when there is no entry.
func Message(lang, english string) string {
	return message(lang, english, 2)
}

// Flash text comes from the query string: bound both the input and the
// recursion, or a crafted URL costs quadratic time.
const maxMessageLen = 4096

func message(lang, english string, depth int) string {
	if lang == LangEN || english == "" || len(english) > maxMessageLen {
		return english
	}
	if v, ok := catalog[lang][msgPrefix+english]; ok {
		return v
	}
	if depth == 0 {
		return english
	}
	for _, p := range messagePatterns() {
		m := p.re.FindStringSubmatch(english)
		if m == nil {
			continue
		}
		v, ok := catalog[lang][p.key]
		if !ok {
			return english
		}
		parts := strings.Split(v, "%s")
		var b strings.Builder
		for i, part := range parts {
			b.WriteString(part)
			if i+1 < len(parts) && i+1 < len(m) {
				b.WriteString(message(lang, m[i+1], depth-1))
			}
		}
		return b.String()
	}
	return english
}
