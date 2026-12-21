package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// manifestWith writes an install.go holding one tool's block, its assets served by srv, and
// returns the checkout root.
func manifestWith(t *testing.T, block string) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "internal", "tools")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	text := "package tools\n\nvar manifest = map[string]Spec{\n" + block + "\t\"next\": {\n\t\tBinary: \"next\",\n\t},\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "install.go"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

func sum(b string) string {
	h := sha256.Sum256([]byte(b))
	return hex.EncodeToString(h[:])
}

// A block whose Version key gofmt aligned under a longer key, as OSV-Scanner's is beside its
// checksums template, moves like any other: the version, the URL and the hash, with the
// alignment kept.
func TestBumpBinaryMovesAnAlignedVersion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2.8.0/tool_linux_amd64":
			_, _ = fmt.Fprint(w, "new bytes")
		case "/v2.8.0/SUMS":
			_, _ = fmt.Fprintf(w, "%s  tool_linux_amd64\n", sum("new bytes"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	block := "\t\"tool\": {\n" +
		"\t\tBinary:               \"tool\",\n" +
		"\t\tVersion:              \"2.7.1\",\n" +
		"\t\tChecksumsURLTemplate: \"" + srv.URL + "/v{version}/SUMS\",\n" +
		"\t\tAssets: map[string]Asset{\n" +
		"\t\t\t\"linux/amd64\": {\n" +
		"\t\t\t\tURL:         \"" + srv.URL + "/v2.7.1/tool_linux_amd64\",\n" +
		"\t\t\t\tURLTemplate: \"" + srv.URL + "/v{version}/tool_linux_amd64\",\n" +
		"\t\t\t\tSHA256:      \"" + sum("old bytes") + "\",\n" +
		"\t\t\t},\n" +
		"\t\t},\n" +
		"\t},\n"
	root := manifestWith(t, block)

	if err := bumpBinary(context.Background(), root, "tool", "2.7.1", "2.8.0"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(root, "internal", "tools", "install.go")) // #nosec G304 -- a file under the test's own temp dir
	if err != nil {
		t.Fatal(err)
	}
	got := string(raw)
	for _, want := range []string{
		"\t\tVersion:              \"2.8.0\",\n",
		"\t\t\t\tURL:         \"" + srv.URL + "/v2.8.0/tool_linux_amd64\",\n",
		"\t\t\t\tSHA256:      \"" + sum("new bytes") + "\",\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the manifest lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "2.7.1") {
		t.Errorf("the old version is still in the manifest:\n%s", got)
	}
	if !strings.Contains(got, "\t\"next\": {\n\t\tBinary: \"next\",\n") {
		t.Errorf("the next tool's block changed:\n%s", got)
	}
}
