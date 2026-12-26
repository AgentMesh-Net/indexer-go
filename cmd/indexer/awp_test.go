package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadSeed(t *testing.T) {
	hexSeed := strings.Repeat("ab", 32)
	dir := t.TempDir()
	private := filepath.Join(dir, "gateway.seed")
	if err := os.WriteFile(private, []byte(hexSeed+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(dir, "shared.seed")
	if err := os.WriteFile(shared, []byte(hexSeed), 0o644); err != nil {
		t.Fatal(err)
	}

	if s, err := loadSeed("X", hexSeed, ""); err != nil || len(s) != 32 {
		t.Fatalf("from env: %v", err)
	}
	if s, err := loadSeed("X", "", private); err != nil || len(s) != 32 {
		t.Fatalf("from file: %v", err)
	}
	for name, c := range map[string][2]string{
		"both set":       {hexSeed, private},
		"world readable": {"", shared},
		"missing file":   {"", filepath.Join(dir, "nope")},
		"short seed":     {"abcd", ""},
		"nothing at all": {"", ""},
	} {
		if _, err := loadSeed("X", c[0], c[1]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
