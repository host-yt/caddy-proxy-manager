package auth

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
)

// MinPasswordLength applies wherever a person chooses a panel password.
const MinPasswordLength = 12

var (
	ErrPasswordTooShort = errors.New("password too short")
	ErrPasswordCommon   = errors.New("password too common")
)

// SecLists xato-net top 1,000,000: lowercased, entries below MinPasswordLength
// dropped, sorted bytewise, one per line. See common_passwords.LICENSE.
//
//go:embed common_passwords.txt.gz
var commonPasswordsGz []byte

// Kept as one string and searched in place: a map of the entries would cost
// several times the memory.
var commonPasswords = sync.OnceValue(func() string {
	zr, err := gzip.NewReader(bytes.NewReader(commonPasswordsGz))
	if err != nil {
		panic(fmt.Sprintf("common password list: %v", err))
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		panic(fmt.Sprintf("common password list: %v", err))
	}
	return string(b)
})

// CheckNewPassword validates a password someone is about to set. Never call it
// at sign-in: accounts created under older rules must still get in.
func CheckNewPassword(password string) error {
	if len(password) < MinPasswordLength {
		return ErrPasswordTooShort
	}
	p := strings.ToLower(strings.TrimSpace(password))
	if p == "" || isCommonPassword(p) {
		return ErrPasswordCommon
	}
	return nil
}

func isCommonPassword(p string) bool {
	list := commonPasswords()
	// Find the first line >= p by byte offset, snapping each probe to its line.
	lineAt := func(i int) string {
		start := strings.LastIndexByte(list[:i], '\n') + 1
		end := strings.IndexByte(list[start:], '\n')
		if end < 0 {
			return list[start:]
		}
		return list[start : start+end]
	}
	i := sort.Search(len(list), func(i int) bool { return lineAt(i) >= p })
	return i < len(list) && lineAt(i) == p
}
