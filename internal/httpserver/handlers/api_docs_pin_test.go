package handlers

import (
	"os"
	"regexp"
	"testing"
)

// A third-party script on the panel origin must be an exact build with a hash.
func TestAPIDocsScriptIsPinned(t *testing.T) {
	src, err := os.ReadFile("api_docs.go")
	if err != nil {
		t.Fatal(err)
	}
	tags := regexp.MustCompile(`<script src="https://[^"]+"[^>]*>`).FindAllString(string(src), -1)
	if len(tags) == 0 {
		t.Fatal("no external script tag found")
	}
	pinned := regexp.MustCompile(`@\d+\.\d+\.\d+/.+" integrity="sha384-`)
	for _, tag := range tags {
		if !pinned.MatchString(tag) {
			t.Errorf("script is not pinned: %s", tag)
		}
	}
}
