//go:build integration

package integration

import (
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The cloud control against a real Google Cloud project: the empty one draugr-ops keeps, with the
// misconfigured resources in testdata/cloud-fixture applied to it for the run and destroyed after.
//
// The unit tests drive a fake Prowler that writes what the scanner expects to read. What only a real
// project proves is that Prowler still writes it: the OCSF a Google Cloud finding carries, the
// region values, the log lines for a denial, and that every permission the preflight asks Google
// about is one Google accepts. Any of those moving turns the control quietly wrong, and none of
// them would change a unit test.
const (
	// cloudLiveProjectEnv names the fixture project. Unset, the test is skipped.
	cloudLiveProjectEnv = "DRAUGR_CLOUD_LIVE_PROJECT"
	// cloudLiveExpectEnv says which identity the job signed in as: "full", holding what Prowler
	// documents, or "narrow", which can see the project and read none of its services.
	cloudLiveExpectEnv = "DRAUGR_CLOUD_LIVE_EXPECT"
	// cloudLiveRunEnv is the run the fixture was applied for, the suffix of its resources' names.
	cloudLiveRunEnv = "DRAUGR_CLOUD_LIVE_RUN"
)

// cloudLiveDisabled is each Prowler service whose API is off in the fixture project, with the reason a
// scan gives for it. draugr-ops turns on compute, logging, monitoring and storage, and the bootstrap
// cloudresourcemanager, iam and serviceusage, so turning on one of these there takes its line out here.
//
// The list is exact rather than "anything disabled is fine": a Prowler that reworded the line it logs
// for a disabled API would leave these services out of the report, which then reads as a project
// holding nothing of that kind.
var cloudLiveDisabled = map[string]string{
	"accessapproval":    "accessapproval.googleapis.com disabled",
	"apikeys":           "apikeys.googleapis.com disabled",
	"bigquery":          "bigquery.googleapis.com disabled",
	"cloudsql":          "sqladmin.googleapis.com disabled",
	"dataproc":          "dataproc.googleapis.com disabled",
	"dns":               "dns.googleapis.com disabled",
	"essentialcontacts": "essentialcontacts.googleapis.com disabled",
	"kms":               "cloudkms.googleapis.com disabled",
}

func TestLiveCloudAccount(t *testing.T) {
	project := os.Getenv(cloudLiveProjectEnv)
	if project == "" {
		t.Skipf("set %s to the fixture project, %s to full or narrow, and %s to the run testdata/cloud-fixture "+
			"was applied for, to scan a real Google Cloud project", cloudLiveProjectEnv, cloudLiveExpectEnv, cloudLiveRunEnv)
	}
	expect, run := os.Getenv(cloudLiveExpectEnv), os.Getenv(cloudLiveRunEnv)
	requireTool(t, "prowler", "the cloud control's scanner")

	dir := t.TempDir()
	descriptor := filepath.Join(dir, "draugr.saga.yaml")
	body := "project: cloud-fixture\nrelease: {version: \"1\"}\nconfig:\n  controls:\n    cloud: {enabled: true}\n" +
		"accounts:\n  fixture: {provider: gcp, project: " + project + "}\n" +
		"components:\n  - name: platform\n    cloud: [{account: fixture}]\n" +
		"  - name: network\n    cloud: [{account: fixture, regions: [us-central1]}]\n"
	// #nosec G703 -- a path under this test's own temporary directory; the environment shapes the content, not the path
	if err := os.WriteFile(descriptor, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	// #nosec G204 -- the binary under test, from $DRAUGR_BIN or LookPath, with arguments this test wrote
	// --no-gate: the fixture fails the benchmark on purpose, and what is asserted is how, not whether.
	cmd := exec.Command(draugrBin(t), "scan", descriptor, "--output", out, "--allow-scan-errors", "--no-gate", "--log-level", "warn")
	cmd.Dir = dir
	if console, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("draugr scan: %v\n%s", err, console)
	}
	data, err := os.ReadFile(filepath.Join(out, "report.json")) // #nosec G304 -- a file this test's scan wrote
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Controls []struct {
			Name       string   `json:"name"`
			ScanErrors []string `json:"scanErrors"`
		} `json:"controls"`
		Targets []struct {
			Kind, Target, Status, Detail string
		} `json:"targets"`
		UnreadChecks []struct {
			Component string   `json:"component"`
			Service   string   `json:"service"`
			Checks    []string `json:"checks"`
			Reason    string   `json:"reason"`
		} `json:"unreadChecks"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	// Each finding with its component, which the SARIF carries and report.json's summary does not.
	sarifData, err := os.ReadFile(filepath.Join(out, "results.sarif")) // #nosec G304 -- a file this test's scan wrote
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Results []struct {
				RuleID    string `json:"ruleId"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Properties struct {
					Component string `json:"component"`
				} `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarifData, &log); err != nil {
		t.Fatal(err)
	}
	for _, c := range doc.Controls {
		if c.Name == "cloud" && len(c.ScanErrors) > 0 {
			t.Fatalf("the cloud control did not run cleanly: %v", c.ScanErrors)
		}
	}
	for _, target := range doc.Targets {
		if target.Kind == "account" && target.Status != "reached" {
			t.Fatalf("the fixture was not reached: %s %s", target.Status, target.Detail)
		}
	}

	switch expect {
	case "narrow":
		// It can see the project and read none of its services.
		unread := map[string]bool{}
		for _, u := range doc.UnreadChecks {
			unread[u.Service] = true
			if !strings.HasPrefix(u.Reason, "denied ") {
				t.Errorf("%s's reason names no permission: %q", u.Service, u.Reason)
			}
		}
		if !unread["compute"] {
			t.Errorf("a scan that cannot read compute left it unlisted: %+v", doc.UnreadChecks)
		}
	default:
		// Everything Prowler documents is held, so nothing is denied, and only the services whose API the
		// project has off are unread, for both components.
		unread := map[string]map[string]string{"platform": {}, "network": {}}
		for _, u := range doc.UnreadChecks {
			if unread[u.Component] == nil {
				unread[u.Component] = map[string]string{}
			}
			unread[u.Component][u.Service] = u.Reason
		}
		for component, got := range unread {
			if !maps.Equal(got, cloudLiveDisabled) {
				t.Errorf("%s's unread services are %v, want the ones the project has off, %v", component, got, cloudLiveDisabled)
			}
		}
		// This run's firewall rules have no region and are the whole account's; its subnet is in
		// us-central1 and is the component's that claims the region.
		var found []string
		for _, r := range log.Runs {
			for _, res := range r.Results {
				uri := ""
				if len(res.Locations) > 0 {
					uri = res.Locations[0].PhysicalLocation.ArtifactLocation.URI
				}
				// The resource's name, wherever Prowler put it, ties a finding to this run.
				if strings.Contains(uri+" "+res.Message.Text, "draugr-fixture-"+run) {
					found = append(found, res.Properties.Component+" "+res.RuleID)
				}
			}
		}
		for _, want := range []string{
			"platform prowler/compute_firewall_ssh_access_from_the_internet_allowed",
			"platform prowler/compute_firewall_rdp_access_from_the_internet_allowed",
			"network prowler/compute_subnet_flow_logs_enabled",
		} {
			if !slices.Contains(found, want) {
				t.Errorf("missing %q among this run's findings %v", want, found)
			}
		}
	}
}
