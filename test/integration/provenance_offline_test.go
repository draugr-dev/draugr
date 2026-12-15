//go:build integration

package integration

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Under --offline the provenance control reaches the registry holding each image, which the
// descriptor names, and nothing else. cosign reaches two third parties unless told otherwise:
// Sigstore's trust-root CDN on every verify, which a trusted-root file replaces, and the
// transparency log for a signature with no inclusion proof, which only cosign's own --offline
// stops. These run the pinned cosign, because the second rests on a flag cosign has deprecated.

// The pinned cosign still accepts --offline on verify. cosign marks the flag deprecated, and a
// release that drops it would make every offline provenance check an error, so an upgrade that
// removes it fails here first.
func TestTheCosignOnPathStillTakesOffline(t *testing.T) {
	cosign := requireTool(t, "cosign", "the point of this test is the flag the pinned cosign accepts")
	// #nosec G204 -- cosign from PATH, with fixed arguments.
	out, err := exec.Command(cosign, "verify", "--offline", "--help").CombinedOutput()
	if err != nil {
		t.Fatalf("cosign verify no longer takes --offline: %v\n%s", err, out)
	}
	// The same call with a flag cosign never had fails, so the pass above is the flag being known
	// rather than --help answering whatever precedes it.
	// #nosec G204 -- cosign from PATH, with fixed arguments.
	if out, err := exec.Command(cosign, "verify", "--draugr-no-such-flag", "--help").CombinedOutput(); err == nil {
		t.Fatalf("cosign accepted a flag it does not have, so this test proves nothing:\n%s", out)
	}
}

// publicTrustRoot fetches Sigstore's public trusted root into a folder of the test's own and
// returns the file, the copy an air-gapped operator would carry in.
func publicTrustRoot(t *testing.T, cosign string) string {
	t.Helper()
	dir := t.TempDir()
	// #nosec G204 -- cosign from PATH, with fixed arguments.
	cmd := exec.Command(cosign, "initialize")
	cmd.Env = append(os.Environ(), "TUF_ROOT="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cosign initialize: %v\n%s", err, out)
	}
	var found string
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() == "trusted_root.json" {
			found = path
		}
		return nil
	})
	if found == "" {
		t.Fatalf("cosign initialize wrote no trusted_root.json under %s", dir)
	}
	return found
}

// scanOffline scans a descriptor with --offline and returns the output directory, whether the
// run passed, and what it printed.
func scanOffline(t *testing.T, saga string) (string, bool, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "provenance.saga.yaml")
	if err := os.WriteFile(path, []byte(saga), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	// #nosec G204 -- the binary under test, from $DRAUGR_BIN or LookPath; the arguments are the
	// descriptor and output directory this test just created.
	cmd := exec.Command(draugrBin(t), "scan", "--offline", path, "--output", out, "--log-level", "warn")
	combined, err := cmd.CombinedOutput()
	t.Logf("draugr scan --offline exit=%v\n%s", err, combined)
	return out, err == nil, string(combined)
}

const chainguardSigner = `      signers:
        - name: chainguard
          images: ["cgr.dev/*"]
          keyless:
            issuer: ` + sigstoreIssuer + `
            identityRegexp: ` + signedIdentity + `
`

// With a trust root, an offline run checks a real signature that carries its own inclusion proof,
// with cosign's --offline set, and finds what an online run finds.
func TestProvenanceVerifiesOfflineAgainstATrustRoot(t *testing.T) {
	cosign := requireTool(t, "cosign", "the point of this test is a real cosign verifying offline")
	root := publicTrustRoot(t, cosign)

	out, passed, printed := scanOffline(t, descriptor(signedImage, chainguardSigner+
		"      trustRoot: "+root+"\n"))
	if got := findings(t, out); len(got) != 0 {
		t.Errorf("a signature verified offline should produce no finding, got %v", got)
	}
	if !passed {
		t.Errorf("the gate should pass when the image verifies offline:\n%s", printed)
	}
}

// Without one, an offline run does not fetch Sigstore's root. It refuses, and says which setting
// would let it check offline.
func TestProvenanceOfflineWithoutATrustRootSaysWhatWouldCheck(t *testing.T) {
	requireTool(t, "cosign", "the point of this test is the control's answer when cosign may not run")

	out, passed, printed := scanOffline(t, descriptor(signedImage, chainguardSigner))
	if !strings.Contains(printed, "config.controls.provenance.trustRoot") {
		t.Errorf("the run should name the setting that checks offline:\n%s", printed)
	}
	if passed {
		t.Error("a check that was not made must not pass")
	}
	// #nosec G304 -- out is under t.TempDir(), which this test passed to the scan.
	if raw, err := os.ReadFile(filepath.Join(out, "results.sarif")); err == nil &&
		strings.Contains(string(raw), "provenance-unexpected-identity") {
		t.Error("an image nobody checked must not be reported as signed by somebody else")
	}
}
