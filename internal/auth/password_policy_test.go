package auth

import (
	"errors"
	"sort"
	"strings"
	"testing"
)

func TestCheckNewPassword(t *testing.T) {
	for password, want := range map[string]error{
		"":                             ErrPasswordTooShort,
		"short":                        ErrPasswordTooShort,
		"elevenchars":                  ErrPasswordTooShort,
		"password1234":                 ErrPasswordCommon,
		"PassWord1234":                 ErrPasswordCommon,
		" password1234 ":               ErrPasswordCommon,
		strings.Repeat(" ", 12):        ErrPasswordCommon,
		"123456789012":                 ErrPasswordCommon,
		"administrator":                ErrPasswordCommon,
		"correct horse battery staple": nil,
		"password1234-but-longer-9x":   nil,
		"line one\nline two":           nil,
		"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00": nil,
		strings.Repeat("\xff", 40):                         nil,
	} {
		if got := CheckNewPassword(password); !errors.Is(got, want) {
			t.Errorf("%q: got %v, want %v", password, got, want)
		}
	}
}

// The search relies on a sorted, normalized list.
func TestCommonPasswordList(t *testing.T) {
	lines := strings.Split(strings.TrimSuffix(commonPasswords(), "\n"), "\n")
	if len(lines) < 40000 {
		t.Fatalf("list has only %d entries", len(lines))
	}
	if !sort.StringsAreSorted(lines) {
		t.Fatal("list is not sorted bytewise")
	}
	for _, l := range lines {
		if len(l) < MinPasswordLength || l != strings.ToLower(strings.TrimSpace(l)) {
			t.Fatalf("entry %q is not normalized", l)
		}
	}
	for _, i := range []int{0, 1, len(lines) / 2, len(lines) - 2, len(lines) - 1} {
		if !isCommonPassword(lines[i]) {
			t.Errorf("entry %d (%q) not found", i, lines[i])
		}
	}
}
