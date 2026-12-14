package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// B-015: the minimum Go version is whatever go.mod says; the docs and the installer must say the same, and go.mod must explain why.
func TestDocsAndInstallerStateTheMinimumGoVersion(t *testing.T) {
	gm, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^go (\d+\.\d+)`).FindStringSubmatch(string(gm))
	if m == nil {
		t.Fatal("no go directive in go.mod")
	}
	want := "Go " + m[1]
	for _, f := range []string{"README.md", "docs/GUIDE.md", "CLAUDE.md"} {
		b, _ := os.ReadFile(f)
		if !strings.Contains(string(b), want) {
			t.Errorf("%s must state the minimum Go version (%q): go.mod says go %s", f, want, m[1])
		}
	}
	if b, _ := os.ReadFile("deploy/install.sh"); !strings.Contains(string(b), m[1]) || strings.Contains(string(b), "1.24+") {
		t.Errorf("deploy/install.sh must name Go %s and not the outdated 1.24+", m[1])
	}
	if !strings.Contains(string(gm), "minimum supported version because the dependency versions") {
		t.Error("go.mod must keep its comment that explains the minimum version")
	}
}
