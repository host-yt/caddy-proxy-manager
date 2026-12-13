package handlers

import (
	"bytes"
	"encoding/csv"
	"slices"
	"testing"
)

func TestCSVSafeRow(t *testing.T) {
	for _, c := range []string{"=HYPERLINK(1)", "+1", "-1", "@SUM(1)", "\t=1", "\r=1"} {
		if got := csvSafeRow([]string{c})[0]; got != "'"+c {
			t.Errorf("csvSafeRow(%q) = %q, want quoted", c, got)
		}
	}
	if got := csvSafeRow([]string{"Acme", ""}); got[0] != "Acme" || got[1] != "" {
		t.Errorf("benign cells changed: %q", got)
	}
}

func TestCSVExportEscapesSemicolons(t *testing.T) {
	var output bytes.Buffer
	writer := csv.NewWriter(&output)
	row := []string{"example;regional;value", `label, "quoted"; suffix`, "+1", ""}
	if err := writer.Write(csvSafeRowEscapingSemicolons(row)); err != nil {
		t.Fatal(err)
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		t.Fatal(err)
	}
	if bytes.ContainsRune(output.Bytes(), ';') {
		t.Error("serialized row contains a semicolon that could be read as a delimiter")
	}
	got, err := csv.NewReader(&output).Read()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{`example\u003Bregional\u003Bvalue`, `label, "quoted"\u003B suffix`, "'+1", ""}
	if !slices.Equal(got, want) {
		t.Errorf("CSV fields = %q, want %q", got, want)
	}
}
