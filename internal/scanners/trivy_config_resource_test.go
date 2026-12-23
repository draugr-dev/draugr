package scanners

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

// Each form Trivy's Kubernetes checks write their message in gives the resource and, where it names
// one, the container; anything else gives nothing, so the line alone places the finding.
func TestTrivyResourceReadsEachFormItsChecksWrite(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		rule, message string
		want          sarif.Resource
	}{
		{"KSV-0013", "Container 'etcd0' of Pod 'etcd0' should specify an image tag",
			sarif.Resource{Name: "etcd0", Container: "etcd0"}},
		{"KSV-0017", "Container 'app' of Deployment 'web' should set 'securityContext.privileged' to false",
			sarif.Resource{Name: "web", Container: "app"}},
		{"KSV-0004", "Container 'app' of 'deployment' 'web' in 'default' namespace should set securityContext.capabilities.drop",
			sarif.Resource{Name: "web", Container: "app"}},
		{"KSV-0104", `container "app" of deployment "web" in "default" namespace should specify a seccomp profile`,
			sarif.Resource{Name: "web", Container: "app"}},
		{"KSV-0036", "Container of Deployment 'web' should set 'spec.automountServiceAccountToken' to false",
			sarif.Resource{Name: "web"}},
		{"KSV-0009", "Deployment 'web' should not set 'spec.template.spec.hostNetwork' to true",
			sarif.Resource{Name: "web"}},
		{"KSV-0110", "deployment web in default namespace should set metadata.namespace to a non-default namespace",
			sarif.Resource{Name: "web"}},
		{"AVD-KSV-0013", "Container 'etcd0' of Pod 'etcd0' should specify an image tag",
			sarif.Resource{Name: "etcd0", Container: "etcd0"}},
		// A container alone, a resource left unnamed, a sentence of another form, and a check of
		// anything but Kubernetes name nothing.
		{"KSV-0999", "Container 'app' should drop all", sarif.Resource{}},
		{"KSV-0013", "Container 'etcd0' of Pod '' should specify an image tag", sarif.Resource{}},
		{"KSV-0118", "container etcd0 in default namespace is using the default security context", sarif.Resource{}},
		{"KSV-0030", "Either Pod or Container should set 'securityContext.seccompProfile.type' to 'RuntimeDefault'", sarif.Resource{}},
		{"AWS-0089", "Bucket 'logs' should have logging enabled", sarif.Resource{}},
		{"KSV-0013", "", sarif.Resource{}},
	} {
		if got := trivyResource(c.rule, c.message); got != c.want {
			t.Errorf("%s %q: %+v, want %+v", c.rule, c.message, got, c.want)
		}
	}
}

// trivy-config's SARIF is read with each Kubernetes finding's resource, and SARIF that cannot be
// read is an error.
func TestTrivyConfigSARIFNamesEachFindingsResource(t *testing.T) {
	t.Parallel()
	rep, err := parseTrivyConfigSARIF(readFixture(t, "etcd-trivy.sarif"), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, r := range rep.Results {
		if r.RuleID == "KSV-0013" {
			got[r.Resource.Name+"/"+r.Resource.Container]++
		}
	}
	if len(got) != 3 || got["etcd0/etcd0"] != 1 || got["etcd1/etcd1"] != 1 || got["etcd2/etcd2"] != 1 {
		t.Errorf("KSV-0013 resources %v, want one in each of etcd0, etcd1 and etcd2", got)
	}
	if _, err := parseTrivyConfigSARIF([]byte("not json"), "", nil); err == nil {
		t.Error("unreadable SARIF was not an error")
	}
}

// KICS names the resource in resource_name, "n/a" for none, and the container in its search key,
// with the name in double braces or bare.
func TestKICSNamesTheResourceAndTheContainer(t *testing.T) {
	t.Parallel()
	for key, want := range map[string]string{
		"metadata.name={{etcd0}}.spec.containers.name={{etcd0}}.image":             "etcd0",
		"metadata.name=web.spec.template.spec.containers.name=app.securityContext": "app",
		"metadata.name={{web}}.spec.initContainers.name={{init-db}}":               "init-db",
		"containers.name={{etcd0}}":                                                "etcd0",
		"metadata.name={{web}}.spec.template.spec.hostNetwork":                     "",
		"resource.aws_s3_bucket[logs].versioning":                                  "",
		"metadata.name={{web}}.spec.sidecarcontainers.name={{x}}":                  "",
		"": "",
	} {
		if got := kicsContainer(key); got != want {
			t.Errorf("%q: container %q, want %q", key, got, want)
		}
	}
	report := `{"queries": [{"query_name": "Invalid Image Tag", "query_id": "583053b7-e632-46f0-b989-f81ff8045385",
	  "severity": "LOW", "files": [
	    {"file_name": "../../src/etcd.yml", "line": 95, "resource_type": "Pod", "resource_name": "etcd0",
	     "search_key": "metadata.name={{etcd0}}.spec.containers.name={{etcd0}}.image"},
	    {"file_name": "../../src/etcd.yml", "line": 2, "resource_type": "Service", "resource_name": "n/a",
	     "search_key": "metadata.name={{etcd-client}}"}]}]}`
	rep, err := parseKICSReport([]byte(report), t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) != 2 {
		t.Fatalf("%d results, want 2", len(rep.Results))
	}
	if got, want := rep.Results[0].Resource, (sarif.Resource{Name: "etcd0", Container: "etcd0"}); got != want {
		t.Errorf("resource %+v, want %+v", got, want)
	}
	if got := rep.Results[1].Resource; got != (sarif.Resource{}) {
		t.Errorf("n/a named %+v, want nothing", got)
	}
}
