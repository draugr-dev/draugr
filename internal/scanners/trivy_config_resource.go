package scanners

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// trivyResourceForm is one way a Trivy Kubernetes check names the resource in its message, and the
// submatches that hold the container, the resource and the kind, 0 for one the form does not hold.
type trivyResourceForm struct {
	re                    *regexp.Regexp
	container, name, kind int
}

// trivyResourceForms are the forms the Kubernetes checks of Trivy's checks bundle write their
// message in, for the checks kicsSameChecks pairs with a KICS query. Trivy names the resource
// nowhere else in its report, and the SARIF reader keeps the message as the finding's detail.
var trivyResourceForms = []trivyResourceForm{
	// Container 'web' of Deployment 'web' should set ..., and KSV-0004's
	// Container 'web' of 'deployment' 'web' in 'default' namespace should set ...
	{re: regexp.MustCompile(`^Container '([^']+)' of '?[A-Za-z]+'? '([^']+)' `), container: 1, name: 2},
	// container "web" of deployment "web" in "default" namespace should specify a seccomp profile
	{re: regexp.MustCompile(`^container "([^"]+)" of [A-Za-z]+ "([^"]+)" `), container: 1, name: 2},
	// Container of Deployment 'web' should set 'spec.automountServiceAccountToken' to false
	{re: regexp.MustCompile(`^Container of [A-Za-z]+ '([^']+)' `), name: 1},
	// Deployment 'web' should not set 'spec.template.spec.hostPID' to true
	{re: regexp.MustCompile(`^([A-Z][A-Za-z]*) '([^']+)' should `), kind: 1, name: 2},
	// deployment web in default namespace should set metadata.namespace to a non-default namespace
	{re: regexp.MustCompile(`^[a-z]+ (\S+) in \S+ namespace should set metadata\.namespace `), name: 1},
}

// trivyResource is the resource a Trivy Kubernetes finding names in its message, and nothing for a
// check of anything else or a message in a form trivyResourceForms does not hold. A name read
// wrongly would keep two tools' copies of one check apart, so a message is read only where a whole
// form matches it.
func trivyResource(ruleID, message string) sarif.Resource {
	if !strings.HasPrefix(strings.TrimPrefix(strings.ToUpper(ruleID), "AVD-"), "KSV") {
		return sarif.Resource{}
	}
	for _, f := range trivyResourceForms {
		m := f.re.FindStringSubmatch(message)
		// A message opening "Container 'web' should" names a container and no resource.
		if m == nil || (f.kind > 0 && strings.EqualFold(m[f.kind], "container")) {
			continue
		}
		r := sarif.Resource{Name: m[f.name]}
		if f.container > 0 {
			r.Container = m[f.container]
		}
		return r
	}
	return sarif.Resource{}
}

// parseTrivyConfigSARIF reads trivy-config's SARIF, with the resource each Kubernetes finding names.
func parseTrivyConfigSARIF(out []byte, _ string, _ plugin.Config) (sarif.Report, error) {
	report, err := sarif.FromSARIF(out)
	if err != nil {
		return sarif.Report{}, fmt.Errorf("read its SARIF: %w", err)
	}
	for i := range report.Results {
		r := &report.Results[i]
		r.Resource = trivyResource(r.RuleID, r.Detail)
	}
	return report, nil
}
