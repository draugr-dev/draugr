package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/builtins"
	"github.com/draugr-dev/draugr/internal/preflight"
)

// reachableProbes answer for every target, so a test leaves the machine for none.
func reachableProbes() preflight.Probes {
	return preflight.Probes{
		Revision: func(context.Context, string, string) (string, error) { return "abc", nil },
		Paths:    func(context.Context, string, string, []string) (string, error) { return "abc", nil },
		Image:    func(context.Context, string, bool) (string, error) { return "readable", nil },
		Host:     func(context.Context, string) (string, error) { return "connects", nil },
		Cluster:  func(context.Context, string) (string, error) { return "answers", nil },
	}
}

const doctorSagaEffects = `project: app
release:
  version: "1.0"
config:
  allowEffects: [ALLOWED]
  controls:
    kubernetes:
      enabled: true
      draugrK8sPolicies: { enabled: false }
      kubeBenchJob: { enabled: true }
clusters:
  dev: { context: kind-dev }
components:
  - name: platform
    kubernetes:
      - cluster: dev
`

// doctor says what the scan does besides reading, and fails where the scan would refuse a scanner
// because nobody accepted it.
func TestDoctorFailsOnAnEffectNobodyAccepted(t *testing.T) {
	for name, tc := range map[string]struct {
		saga, flag string
		refused    string
	}{
		"nothing accepted":      {"", "", "mutate and privilege"},
		"one accepted":          {"mutate", "", "privilege"},
		"accepted in the Saga":  {"mutate, privilege", "", ""},
		"accepted by the flag":  {"", "mutate,privilege", ""},
		"accepted between both": {"mutate", "privilege", ""},
	} {
		t.Run(name, func(t *testing.T) {
			path := writeSaga(t, strings.Replace(doctorSagaEffects, "ALLOWED", tc.saga, 1))
			run := doctorRun{reach: true, probes: reachableProbes()}
			if tc.flag != "" {
				run.allowEffects = strings.Split(tc.flag, ",")
			}
			var out bytes.Buffer
			err := runDoctor(context.Background(), &out, builtins.Registry(), path, run, fakeDetect("kubectl"), nil)
			if !strings.Contains(out.String(), "EFFECTS") || !strings.Contains(out.String(), "kube-bench-job") {
				t.Errorf("no effects listed:\n%s", out.String())
			}
			if refused := strings.Contains(out.String(), "✗ not accepted"); refused != (tc.refused != "") {
				t.Errorf("refused shown = %v:\n%s", refused, out.String())
			}
			if tc.refused == "" {
				if err != nil {
					t.Errorf("err = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "would not run kube-bench-job") ||
				!strings.Contains(err.Error(), ": add "+tc.refused+" to config.allowEffects") {
				t.Errorf("err = %v, want it to name the scanner and %s", err, tc.refused)
			}

			run.json = true
			out.Reset()
			if err := runDoctor(context.Background(), &out, builtins.Registry(), path, run, fakeDetect("kubectl"), nil); err == nil {
				t.Error("--json passes what the terminal refuses")
			}
			var got struct{ Effects []plannedEffect }
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if len(got.Effects) == 0 || got.Effects[len(got.Effects)-1].Consent != effectRefused {
				t.Errorf("effects = %+v, want a refused one", got.Effects)
			}
		})
	}
}

func TestDoctorRefusesAnEffectThatIsNotOne(t *testing.T) {
	cmd := newDoctorCommand()
	cmd.SetArgs([]string{"--allow-effects", "mutat"})
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "--allow-effects") {
		t.Errorf("err = %v", err)
	}
}

const doctorSagaTrustRoot = `project: app
release:
  version: "1.0"
config:
  controls:
    provenance:
      enabled: true
TRUST
components:
  - name: web
    images:
      - image: ghcr.io/acme/web:1.0
`

// A trust root of the descriptor's own is checked, and the host the public one comes from is not
// listed for a scan that never asks it.
func TestDoctorChecksTheTrustRoot(t *testing.T) {
	const host = "tuf-repo-cdn.sigstore.dev"
	root := filepath.Join(t.TempDir(), "root.json")
	if err := os.WriteFile(root, []byte(`{"mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		path   string
		listed bool
		want   string
	}{
		"none":    {"", true, ""},
		"usable":  {root, false, ""},
		"missing": {root + ".gone", false, "the provenance control's trustRoot, " + root + ".gone, cannot be read"},
	} {
		t.Run(name, func(t *testing.T) {
			line := ""
			if tc.path != "" {
				line = "      trustRoot: " + tc.path
			}
			path := writeSaga(t, strings.Replace(doctorSagaTrustRoot, "TRUST", line, 1))
			var out bytes.Buffer
			err := runDoctor(context.Background(), &out, builtins.Registry(), path,
				doctorRun{reach: true, probes: reachableProbes()}, fakeDetect("cosign"), nil)
			if listed := strings.Contains(out.String(), host); listed != tc.listed {
				t.Errorf("%s listed = %v, want %v:\n%s", host, listed, tc.listed, out.String())
			}
			if (err != nil) != (tc.want != "") || !strings.Contains(out.String(), tc.want) {
				t.Errorf("err = %v, want %q in:\n%s", err, tc.want, out.String())
			}
		})
	}
}
