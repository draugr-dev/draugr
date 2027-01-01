package report

import (
	"bytes"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/norn"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/skald"
	"github.com/draugr-dev/draugr/pkg/tui"
)

func TestShortReasonKeepsWhatWentWrong(t *testing.T) {
	for _, c := range []struct{ detail, want string }{
		// The last clause repeats the address, so the one before it says what happened.
		{"trivy-fs: git clone: exit status 128: remote: Repository not found.\nfatal: repository 'https://github.com/acme/x/' not found",
			"Repository not found"},
		{`trivy image ghcr.io/acme/billing:4.1: GET https://ghcr.io/v2/acme/billing/manifests/4.1: MANIFEST_UNKNOWN: manifest unknown`,
			"manifest unknown"},
		{"draugr-headers: Get \"https://shop.invalid\": dial tcp: lookup shop.invalid: no such host", "no such host"},
		{"a single clause.", "a single clause"},
		// A tool the kernel killed says so in one clause, so the reason is the whole of it.
		{"run gitleaks: was killed by SIGKILL, usually because memory ran out",
			"was killed by SIGKILL, usually because memory ran out"},
		// A crashed tool's reason starts at "crashed", which decides whether to retry or report it, and
		// names a signal after a colon of its own.
		{"run trivy: exit status 2: crashed: fatal error: fault (SIGSEGV: segmentation violation)",
			"crashed: fatal error: fault (SIGSEGV: segmentation violation)"},
		{"run trivy: exit status 2: crashed: panic: runtime error: invalid memory address or nil pointer dereference (SIGSEGV: segmentation violation)",
			"crashed: panic: runtime error: invalid memory address or nil pointer dereference (SIGSEGV: segmentation violation)"},
		{"run trivy: exit status 2: crashed: panic: boom", "crashed: panic: boom"},
		// git's `fatal` says only that it failed, so the last clause speaks, without the address.
		{"gitleaks: git clone: exit status 128: fatal: repository '/home/u/shop/app' does not exist",
			"repository does not exist"},
		// However long, a reason is kept whole: its end is often what to do about it.
		{"draugr-k8s-policies: " + strings.Repeat("x", 120), strings.Repeat("x", 120)},
		// An apostrophe in prose is no quoted address, so the clause holding it is the reason, beside
		// git's single-quoted repository above.
		{"nuclei: auth.tokenEnv: $STAGING_API_TOKEN is not listed in $DRAUGR_TOKEN_ENVS. Set DRAUGR_TOKEN_ENVS=STAGING_API_TOKEN in the pipeline's environment (comma-separated for several)",
			"$STAGING_API_TOKEN is not listed in $DRAUGR_TOKEN_ENVS. Set DRAUGR_TOKEN_ENVS=STAGING_API_TOKEN in the pipeline's environment (comma-separated for several)"},
		{"run x: token: the runner's variable isn't set", "the runner's variable isn't set"},
		// An imported SARIF file that cannot be read for this run says why, the file being the target,
		// and what to do, whole within the width.
		{"sarif-import: reports/bandit.sarif: scanned 4f2a9c1e7b3d, this run reads 123509aace3d. Run the tool again",
			"scanned 4f2a9c1e7b3d, this run reads 123509aace3d. Run the tool again"},
		{"sarif-import: reports/bandit.sarif: file has 4f2a9c1e7b3d, commit is 123509aace3d. Fix commit, or run the tool again",
			"file has 4f2a9c1e7b3d, commit is 123509aace3d. Fix commit, or run the tool again"},
		{"sarif-import: reports/bandit.sarif: names repository draugr-demo, which component api does not declare",
			"names repository draugr-demo, which component api does not declare"},
		// A message that ends in the value it is about keeps the clause that says what is wrong with it.
		{"run grype: exit status 1: invalid VEX status in vex-add setting: vex.json",
			"invalid VEX status in vex-add setting: vex.json"},
		{"run x: exit status 1: rules/custom.yaml", "rules/custom.yaml"},
		// Git's refusal of another user's repository names the setting, not its closing line.
		{"git clone: exit status 128: fatal: detected dubious ownership in repository at '/work/.git' To add an exception for this directory, call: git config --global --add safe.directory /work/.git fatal: Could not read from remote repository. Please make sure you have the correct access rights and the repository exists.",
			"another user owns it; if trusted, add to Git's safe.directory: /work/.git"},
		// A registry's request id is not a reason; the clause before it is.
		{"run trivy: exit status 1: … UNAUTHORIZED: authentication required, visit https://aka.ms/acr/authorization for more information. CorrelationId: 5bf38f62-783a-4cad-a09e-5262470783fa",
			"authentication required"},
		// The Kubernetes API server's refusal opens with the identity the scan ran as. The reason is
		// what the credential lacks: the verb, the resource, its API group and where.
		{`draugr-k8s-policies: list clusterrolebindings: clusterrolebindings.rbac.authorization.k8s.io is forbidden: User "system:serviceaccount:ft-rbac:ft-view" cannot list resource "clusterrolebindings" in API group "rbac.authorization.k8s.io" at the cluster scope`,
			"cannot list clusterrolebindings (rbac.authorization.k8s.io) at the cluster scope"},
		// In a namespace, from the core API group, whose empty name is left out.
		{`draugr-k8s-policies: list pods: namespace "team-a": pods is forbidden: User "system:serviceaccount:team-a:scanner" cannot list resource "pods" in API group "" in the namespace "team-a"`,
			`cannot list pods in the namespace "team-a"`},
		// An authorizer's own note after the refusal, and an identity with an escaped quote in it.
		{`draugr-k8s-policies: list roles: roles.rbac.authorization.k8s.io is forbidden: User "o\"brien@example.com" cannot list resource "roles" in API group "rbac.authorization.k8s.io" at the cluster scope: RBAC: clusterrole.rbac.authorization.k8s.io "auditor" not found`,
			"cannot list roles (rbac.authorization.k8s.io) at the cluster scope"},
		// A refusal in a namespace, from an API group of its own.
		{`list x: User "u" cannot list resource "verylongresourcenamesthatgoonandon" in API group "some.very.long.group.example.com" in the namespace "a-namespace-with-a-long-name"`,
			`cannot list verylongresourcenamesthatgoonandon (some.very.long.group.example.com) in the namespace "a-namespace-with-a-long-name"`},
	} {
		if got := shortReason(c.detail); got != c.want {
			t.Errorf("shortReason(%q) = %q, want %q", c.detail, got, c.want)
		}
	}
}

// Each report says the whole reason, whose end is what to do about it: the console wrapped under the
// target, at a terminal's width or into a file, and the HTML and markdown in full.
func TestAReasonIsReadableToItsEnd(t *testing.T) {
	reason := "its advisory database is not in /home/ci/.draugr/data/retirejs, and it would download one from " +
		"GitHub (--offline or DRAUGR_OFFLINE is set). Scan once on a machine with a network, then copy " +
		"/home/ci/.draugr/data/retirejs to this one"
	msg := "retire.js cannot run offline: " + reason
	d := Data{Run: engine.Result{
		Controls:   map[string]plugin.ControlResult{"sca": {Report: sarif.Report{}}},
		ScanErrors: map[string][]string{"sca": {msg}},
		Stats:      engine.Stats{Failures: []engine.Unscanned{{Control: "sca", Kind: "repository", Target: ".", Detail: msg}}},
		Targets: []engine.TargetOutcome{{Kind: "repository", Target: ".", Status: engine.TargetFailed, Detail: msg,
			Components: []string{"web"}}},
	}}
	for _, cols := range []int{0, 60, 240} {
		var b strings.Builder
		writeUnreached(&b, tui.Painter{}, cols, "  ", "Target",
			[]unreachedRow{{name: "repository .", components: []string{"web"}, why: shortReason(msg)}})
		if got := strings.Join(strings.Fields(b.String()), " "); !strings.Contains(got, reason) {
			t.Errorf("at %d columns:\n%s", cols, b.String())
		}
		for _, line := range strings.Split(b.String(), "\n") {
			if limit := max(cols, messageWidth+4); cols > 0 && len(line) > min(limit, cols) {
				t.Errorf("at %d columns, a line of %d: %q", cols, len(line), line)
			}
		}
	}
	for name, r := range map[string]Reporter{"html": htmlReporter{}, "markdown": markdownReporter{}} {
		var b strings.Builder
		if err := r.Render(&b, d); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), "Scan once on a machine with a network, then copy /home/ci/.draugr/data/retirejs to this one") {
			t.Errorf("the %s report cuts the reason", name)
		}
		// The same where another scanner read the target, which leaves the reason an error of the
		// control and not of the target.
		partial := d
		partial.Run.Stats.Failures = nil
		partial.Run.Targets = []engine.TargetOutcome{{Kind: "repository", Target: ".", Status: engine.TargetReached}}
		b.Reset()
		if err := r.Render(&b, partial); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), "then copy /home/ci/.draugr/data/retirejs to this one") {
			t.Errorf("the %s report cuts the reason of a control's error", name)
		}
	}
}

// failedRepository is a repository every scanner failed to clone, as the engine accounts for it.
func failedRepository(url string, components ...string) engine.TargetOutcome {
	return engine.TargetOutcome{Kind: "repository", Target: url + "@main", Status: engine.TargetFailed,
		Detail: "trivy-fs: git clone " + url + ": exit status 128: remote: Repository not found.", Components: components}
}

// Two repositories on one component, one of them shared with a second component and read, the
// other not: the errors block names the one not read, once, with the component it leaves
// unscanned, and the control's own row no longer repeats the scanner's message.
func TestErrorsNameEachTargetOnce(t *testing.T) {
	const archive = "https://github.com/acme/api-archive"
	msg := "trivy-fs: git clone " + archive + ": exit status 128: remote: Repository not found."
	d := Data{
		Run: engine.Result{
			Controls:   map[string]plugin.ControlResult{"sca": {Report: sarif.Report{}}},
			ScanErrors: map[string][]string{"sca": {msg, "trivy-fs: database download failed"}, "secrets": {msg}},
			Stats: engine.Stats{Failures: []engine.Unscanned{
				{Control: "sca", Kind: "repository", Target: archive, Detail: msg},
				{Control: "secrets", Kind: "repository", Target: archive, Detail: msg},
			}},
			Targets: []engine.TargetOutcome{
				{Kind: "repository", Target: "https://github.com/acme/api@main", Status: engine.TargetReached, Components: []string{"api", "web"}},
				failedRepository(archive, "api"),
			},
		},
		Verdict: norn.Result{Verdict: norn.Fail, Controls: []norn.ControlOutcome{{Control: "sca", Verdict: norn.Pass}}},
		Components: []ComponentVerdict{
			{Name: "api", Verdict: norn.Pass, Unscanned: []engine.Unscanned{{Control: "sca", Kind: "repository", Target: archive}}},
			{Name: "web", Verdict: norn.Pass},
		},
	}
	out := renderWith(t, consoleReporter{}, d)
	for _, want := range []string{
		"ERRORS  1 of 2 targets not reached",
		"repository " + archive + "@main  api         Repository not found",
		"api  ERROR  no findings",
		"web  pass   no findings",
		// An error that is not a target's stays under its control.
		"trivy-fs: database download failed",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if n := strings.Count(out, "api-archive"); n != 1 {
		t.Errorf("the repository is named %d times, want once:\n%s", n, out)
	}
	if strings.Contains(out, "acme/api@main") {
		t.Errorf("a repository that was read is listed as an error:\n%s", out)
	}
}

// A target two components declare leaves both unscanned.
func TestErrorsListEveryComponentATargetLeavesUnscanned(t *testing.T) {
	d := Data{Run: engine.Result{Targets: []engine.TargetOutcome{failedRepository("https://github.com/acme/lib", "api", "web")}}}
	if out := renderWith(t, consoleReporter{}, d); !strings.Contains(out, "repository https://github.com/acme/lib@main  api, web") {
		t.Errorf("the second component is missing:\n%s", out)
	}
}

// Capped as the findings are, so a run against a registry that is down does not bury the verdict
// under a row per image, and --top 0 names every one.
func TestErrorsAreCappedUnlessTopZero(t *testing.T) {
	var targets []engine.TargetOutcome
	for i := range errorRowsShown + 3 {
		targets = append(targets, failedRepository(fmt.Sprintf("https://github.com/acme/r%02d", i), "api"))
	}
	d := Data{Run: engine.Result{Targets: targets}}
	last := fmt.Sprintf("acme/r%02d", errorRowsShown+2)
	out := renderWith(t, consoleReporter{}, d)
	if strings.Contains(out, last) || !strings.Contains(out, "… and 3 more · --top 0 lists every one") {
		t.Errorf("the default view named the last target or left it uncounted:\n%s", out)
	}
	d.TopN = -1
	if out := renderWith(t, consoleReporter{}, d); !strings.Contains(out, last) || strings.Contains(out, "more · --top 0") {
		t.Errorf("--top 0 left a target unnamed:\n%s", out)
	}
}

// A run that accepted its errors says so on the line under the verdict, with how much it did not
// reach where that is known, and the title line keeps the verdict alone.
func TestAcceptedErrorsMarkTheVerdictPartial(t *testing.T) {
	d := Data{
		AcceptedErrors: true,
		Verdict:        norn.Result{Verdict: norn.Pass},
		Run: engine.Result{Targets: []engine.TargetOutcome{
			failedRepository("https://github.com/acme/a", "api"),
			{Kind: "image", Target: "ghcr.io/acme/api:1", Status: engine.TargetReached},
		}},
	}
	out := renderWith(t, consoleReporter{}, d)
	if first, rest, _ := strings.Cut(out, "\n"); strings.Contains(first, "artial") ||
		!strings.HasPrefix(strings.TrimLeft(rest, "\n"), " Partial: 1 of 2 targets not reached, and the run accepted it.") {
		t.Errorf("the line under the verdict does not say the pass is partial, or the title does:\n%s", out)
	}
	d.Run.Targets = d.Run.Targets[1:]
	if out := renderWith(t, consoleReporter{}, d); !strings.Contains(out, " Partial: the run accepted its scan errors.") {
		t.Errorf("errors accepted with every target reached must still mark the pass:\n%s", out)
	}
	d.AcceptedErrors = false
	if out := renderWith(t, consoleReporter{}, d); strings.Contains(out, "artial") {
		t.Errorf("a run that accepted nothing is marked partial:\n%s", out)
	}
}

// consoleCaveatGroup is a heading of the console's caveats block, the line over it naming what every
// group shares where the block has one, whether it carries the mark, the rows under it with their
// runs of spaces closed up, and the line counting the rows it left out.
type consoleCaveatGroup struct {
	over    string
	heading string
	marked  bool
	rows    []string
	more    string
}

// consoleCaveats reads the console's caveats block back into its header, its groups, and the line
// it closes on, which is empty where it left nothing out and folded nothing. A row not indented past
// its heading fails the test, because without color the indent is all that puts it under the
// heading. A mark on the line over the groups marks each group under it.
func consoleCaveats(t *testing.T, out string) (header string, groups []consoleCaveatGroup, closing string) {
	t.Helper()
	_, block, ok := strings.Cut(out, "\nCAVEATS  ")
	if !ok {
		t.Fatalf("no CAVEATS block:\n%s", out)
	}
	block, _, _ = strings.Cut(block, "\n\n")
	lines := strings.Split(block, "\n")
	header = "CAVEATS  " + lines[0]
	type line struct {
		text   string
		indent int
		marked bool
	}
	var body []line
	for _, l := range lines[1:] {
		head, tail, marked := strings.Cut(l, "✗ ")
		plain := l
		if marked && strings.TrimLeft(head, " ") == "" {
			plain = head + "  " + tail
		} else {
			marked = false
		}
		text := strings.TrimLeft(plain, " ")
		body = append(body, line{text, len(plain) - len(text), marked})
	}
	if len(body) == 0 {
		return header, nil, ""
	}
	top := body[0].indent
	nested := slices.ContainsFunc(body, func(l line) bool { return l.indent >= top+4 })
	headingAt := top
	if nested {
		headingAt = top + 2
	}
	over, overMarked := "", false
	for _, l := range body {
		switch {
		case l.indent == 2 && strings.HasPrefix(l.text, "--top 0 "):
			closing = l.text
		case nested && l.indent == top:
			over, overMarked = l.text, l.marked
		case l.indent == headingAt:
			groups = append(groups, consoleCaveatGroup{over: over, heading: l.text, marked: l.marked || overMarked})
		case len(groups) == 0 || l.indent < headingAt+2:
			t.Errorf("row %q is not indented under its heading:\n%s", l.text, out)
		case strings.HasPrefix(l.text, "… and "):
			groups[len(groups)-1].more = l.text
		default:
			g := &groups[len(groups)-1]
			g.rows = append(g.rows, strings.Join(strings.Fields(l.text), " "))
		}
	}
	return header, groups, closing
}

// What was declared and never looked at, what a scanner could not measure and what was not read
// are one block, grouped by kind, controls and component, each heading saying which it is.
func TestCaveatsGatherEveryShortfallThatDoesNotFail(t *testing.T) {
	d := Data{
		Uncovered: []Gap{{Component: "web", Surface: "hosts", Controls: []string{"dast", "headers", "tls"}}},
		Run: engine.Result{
			Skipped: []engine.SkippedJob{{Control: "kubernetes", Scanner: "kube-bench-job", Component: "payments",
				Reason: "audits the whole cluster and cannot be narrowed to namespace payments"}},
			Inputs: []engine.InputCoverage{{Component: "api", Control: "sca", Unread: []engine.UnreadInput{
				{Repository: "https://github.com/acme/api", Path: "go.mod", Reason: "no packages read"}}}},
			UnreadChecks: []engine.UnreadChecks{{Component: "platform", Control: "cloud", Group: "compute",
				Checks: []string{"compute_firewall_ssh_access_from_the_internet_allowed", "compute_instance_public_ip"},
				Reason: "denied compute.instances.list"}},
		},
	}
	out := renderWith(t, consoleReporter{}, d)
	header, groups, more := consoleCaveats(t, out)
	if want := "CAVEATS  do not fail the run · config.gate.failOnCaveats lists the kinds that do"; header != want {
		t.Errorf("header = %q, want %q", header, want)
	}
	want := []consoleCaveatGroup{
		{heading: "not-checked · web", rows: []string{"hosts controls off: dast, headers, tls"}},
		{heading: "not-measured · payments", rows: []string{"kube-bench-job audits the whole cluster and cannot be narrowed to namespace payments"}},
		{heading: "unread-files · sca · api", rows: []string{"go.mod no packages read"}},
		{heading: "unread-checks · platform", rows: []string{"compute 2 checks unread · denied compute.instances.list"}},
	}
	if !reflect.DeepEqual(groups, want) || more != "" {
		t.Errorf("groups = %+v, more %q\nwant %+v:\n%s", groups, more, want, out)
	}
	if strings.Contains(out, "ERRORS") {
		t.Errorf("a caveat is listed as an error:\n%s", out)
	}
}

// A service's row counts the checks with no result and those read in part apart, and leaves out a
// count of none.
func TestAnUnreadChecksRowCountsThePartlyRead(t *testing.T) {
	for _, c := range []struct {
		unread, partly []string
		want           string
	}{
		{[]string{"a", "b"}, nil, "2 checks unread · denied iam:GetRole"},
		{[]string{"a"}, []string{"b", "c"}, "1 check unread · 2 checks partly read · denied iam:GetRole"},
		{nil, []string{"b"}, "1 check partly read · denied iam:GetRole"},
	} {
		g := engine.UnreadChecks{Group: "iam", Checks: c.unread, PartlyRead: c.partly, Reason: "denied iam:GetRole"}
		if got := unreadDetail(g); got != c.want {
			t.Errorf("%v, %v = %q, want %q", c.unread, c.partly, got, c.want)
		}
	}
}

// Caveats sharing a kind, controls and component sit under one heading, the kinds in the order the
// setting lists them, then by controls and component. Two components and two sets of controls, so
// neither can be folded into the other's group. A run past the cap cuts each group, not the block:
// every group keeps a row, the largest gives up the most, and each says how many it left out. The
// gate fails on the files, so each is a row of its own. --top 0 draws every row.
func TestCaveatsGroupByKindControlsAndComponent(t *testing.T) {
	unread := func(component, control string, paths ...string) engine.InputCoverage {
		in := engine.InputCoverage{Component: component, Control: control}
		for _, p := range paths {
			in.Unread = append(in.Unread, engine.UnreadInput{Repository: component, Path: p, Reason: "no lockfile"})
		}
		return in
	}
	d := Data{
		FailOnCaveats: []saga.CaveatKind{saga.CaveatUnreadFiles},
		Uncovered:     []Gap{{Component: "web", Surface: "hosts", Controls: []string{"dast"}}},
		Run: engine.Result{Inputs: []engine.InputCoverage{
			unread("web", "sca", "a/package.json", "b/package.json"),
			unread("api", "sca", "c/package.json"),
			unread("api", "licenses", "d/pyproject.toml", "e/pyproject.toml", "f/pyproject.toml", "g/pyproject.toml",
				"h/pyproject.toml", "i/pyproject.toml"),
			unread("worker", "sca", "j/package.json", "k/package.json"),
		}},
	}
	out := renderWith(t, consoleReporter{}, d)
	_, groups, closing := consoleCaveats(t, out)
	want := []consoleCaveatGroup{
		{heading: "not-checked · web", rows: []string{"hosts controls off: dast"}},
		{heading: "unread-files · licenses · api", marked: true, rows: []string{
			"d/pyproject.toml no lockfile", "e/pyproject.toml no lockfile", "f/pyproject.toml no lockfile",
			"g/pyproject.toml no lockfile"}, more: "… and 2 more"},
		{heading: "unread-files · sca · api", marked: true, rows: []string{"c/package.json no lockfile"}},
		{heading: "unread-files · sca · web", marked: true, rows: []string{"a/package.json no lockfile", "b/package.json no lockfile"}},
		{heading: "unread-files · sca · worker", marked: true, rows: []string{"j/package.json no lockfile", "k/package.json no lockfile"}},
	}
	if !reflect.DeepEqual(groups, want) || closing != "--top 0 lists every one" {
		t.Errorf("groups = %+v, closing %q\nwant %+v:\n%s", groups, closing, want, out)
	}

	d.TopN = -1
	out = renderWith(t, consoleReporter{}, d)
	_, groups, closing = consoleCaveats(t, out)
	want[1].rows = append(want[1].rows, "h/pyproject.toml no lockfile", "i/pyproject.toml no lockfile")
	want[1].more = ""
	if !reflect.DeepEqual(groups, want) || closing != "" {
		t.Errorf("--top 0: groups = %+v, closing %q\nwant %+v:\n%s", groups, closing, want, out)
	}
}

// A field every group shares is said once, on a line over the groups, and each heading names only
// what sets its group apart. Where every group is of a kind the gate fails on, the mark is on that
// line. One group says everything on its own heading.
func TestCaveatsSayWhatEveryGroupSharesOnce(t *testing.T) {
	unread := func(control, path string) engine.InputCoverage {
		return engine.InputCoverage{Component: "api", Control: control, Unread: []engine.UnreadInput{
			{Repository: "api", Path: path, Reason: "no lockfile"}}}
	}
	d := Data{Run: engine.Result{Inputs: []engine.InputCoverage{unread("licenses", "a/go.mod"), unread("sca", "b/go.mod")}}}
	out := renderWith(t, consoleReporter{}, d)
	_, groups, _ := consoleCaveats(t, out)
	want := []consoleCaveatGroup{
		{over: "unread-files · api", heading: "licenses", rows: []string{"a/go.mod no lockfile"}},
		{over: "unread-files · api", heading: "sca", rows: []string{"b/go.mod no lockfile"}},
	}
	if !reflect.DeepEqual(groups, want) {
		t.Errorf("groups = %+v\nwant %+v:\n%s", groups, want, out)
	}
	if !strings.Contains(out, "\n  unread-files · api\n    licenses\n      a/go.mod  no lockfile\n") {
		t.Errorf("the shared line is not over the groups:\n%s", out)
	}

	d.FailOnCaveats = []saga.CaveatKind{saga.CaveatUnreadFiles}
	out = renderWith(t, consoleReporter{}, d)
	if !strings.Contains(out, "\n  ✗ unread-files · api\n      licenses\n        a/go.mod  no lockfile\n") ||
		strings.Count(out, "✗") != 1 {
		t.Errorf("the mark is not said once, over the groups:\n%s", out)
	}

	d.FailOnCaveats = nil
	d.Run.Inputs = d.Run.Inputs[:1]
	if _, groups, _ := consoleCaveats(t, renderWith(t, consoleReporter{}, d)); len(groups) != 1 ||
		groups[0].over != "" || groups[0].heading != "unread-files · licenses · api" {
		t.Errorf("one group: %+v", groups)
	}
}

// A group whose rows do not fit the terminal says each reason once, with the rows it covers under
// it, so no line runs past the edge and no path or reason is cut. Said once for two files, the
// reason speaks of both. Rows that fit stay a table, each with its own reason as written.
func TestCaveatRowsThatDoNotFitSayTheReasonOnce(t *testing.T) {
	const reason = "archive extension, not read · add to ignore to accept it unread"
	var rows []caveat
	for _, p := range []string{"s2/testdata/4f9e1a0da7915a3d69632f5613ed78bc998a8a23.zst", "zip/testdata/dd.zip"} {
		rows = append(rows, caveat{what: p, detail: reason + " (secrets)", by: "secrets", key: saga.CaveatUnreadFiles})
	}
	var b bytes.Buffer
	writeCaveatGroupRows(&b, tui.Plain(), 80, "    ", rows)
	want := "    archive extension, not read · add to ignore to accept them unread\n      s2/testdata/4f9e1a0da7915a3d69632f5613ed78bc998a8a23.zst\n      zip/testdata/dd.zip\n"
	if b.String() != want {
		t.Errorf("at 80 columns:\n%s\nwant\n%s", b.String(), want)
	}
	for _, l := range strings.Split(b.String(), "\n") {
		if n := utf8.RuneCountInString(l); n > 80 {
			t.Errorf("%d columns: %q", n, l)
		}
	}
	b.Reset()
	writeCaveatGroupRows(&b, tui.Plain(), 200, "    ", rows)
	if !strings.Contains(b.String(), "    zip/testdata/dd.zip") || strings.Count(b.String(), reason) != 2 {
		t.Errorf("at 200 columns the rows are not a table:\n%s", b.String())
	}
}

// tryRows is the console's TRY block, a row each with its runs of spaces closed up, and nil where
// the console has no such block.
func tryRows(out string) []string {
	_, block, ok := strings.Cut(out, "\nTRY\n")
	if !ok {
		return nil
	}
	var rows []string
	for _, l := range strings.Split(strings.TrimRight(block, "\n"), "\n") {
		if !strings.HasPrefix(l, "  ") {
			break
		}
		rows = append(rows, strings.Join(strings.Fields(l), " "))
	}
	return rows
}

// TRY offers the HTML report wherever the console cut a block short and the run writes no HTML
// report: the caveats past their ten rows, the targets not reached past theirs, or the findings
// past the list's. In every view, compact included. Nothing cut, or an HTML report already written,
// and it is not offered. A run that wrote no reports is offered the formats explain and --base read
// as well, in the directory explain looks in. Two components, each with its own caveats, so the cut
// is counted across them.
func TestTheHTMLReportIsOfferedWhereTheConsoleCutABlock(t *testing.T) {
	unread := func(component string, n int) engine.InputCoverage {
		in := engine.InputCoverage{Component: component, Control: "sca"}
		for i := range n {
			// A reason of its own each, so no two files are folded into one row.
			in.Unread = append(in.Unread, engine.UnreadInput{Repository: component, Path: fmt.Sprintf("m%02d/go.mod", i),
				Reason: fmt.Sprintf("not parsed: line %d", i)})
		}
		return in
	}
	cutCaveats := Data{Run: engine.Result{Inputs: []engine.InputCoverage{unread("api", 6), unread("web", 6)}}}
	var targets []engine.TargetOutcome
	for i := range errorRowsShown + 1 {
		targets = append(targets, failedRepository(fmt.Sprintf("https://github.com/acme/r%02d", i), "api", "web"))
	}
	cutErrors := Data{Run: engine.Result{Targets: targets}}
	whole := Data{Run: engine.Result{Inputs: []engine.InputCoverage{unread("api", 5), unread("web", 5)}}}

	const why = reportRowSays
	for _, c := range []struct {
		name string
		d    Data
		want []string
	}{
		{"caveats cut, no reports", cutCaveats, []string{"--report json,sarif,html -o .draugr/out " + why}},
		{"targets cut, no reports", cutErrors, []string{"--report json,sarif,html -o .draugr/out " + why}},
		{"caveats cut, json and sarif written", withReports(cutCaveats, "out", "json", "sarif"), []string{"--report json,sarif,html " + why}},
		{"caveats cut, an HTML report written", withReports(cutCaveats, "out", "html"), nil},
		{"nothing cut", whole, nil},
		{"caveats cut, compact", withView(cutCaveats, ViewCompact), []string{"--report json,sarif,html -o .draugr/out " + why}},
	} {
		if got := tryRows(renderWith(t, consoleReporter{}, c.d)); !slices.Equal(got, c.want) {
			t.Errorf("%s: TRY = %q, want %q", c.name, got, c.want)
		}
	}
	// --top 0 draws every row, so nothing is cut.
	all := cutCaveats
	all.TopN = -1
	if got := tryRows(renderWith(t, consoleReporter{}, all)); got != nil {
		t.Errorf("--top 0: TRY = %q, want none", got)
	}
}

func withReports(d Data, dir string, formats ...string) Data {
	d.ReportsDir, d.Reports = dir, formats
	return d
}

func withView(d Data, v View) Data {
	d.View = v
	return d
}

// A caveat row standing for several files sends a reader to --evidence for their names, from TRY,
// unless the run is under --evidence already or the row falls past the cut.
func TestAFoldedCaveatRowOffersEvidence(t *testing.T) {
	cargo := func(component string) engine.InputCoverage {
		return engine.InputCoverage{Component: component, Control: "licenses", Unread: []engine.UnreadInput{
			{Repository: component, Path: "a/Cargo.lock", Reason: "records no licenses for 2 packages", Kind: "cargo"},
			{Repository: component, Path: "b/Cargo.lock", Reason: "records no licenses for 3 packages", Kind: "cargo"},
		}}
	}
	d := Data{Run: engine.Result{Inputs: []engine.InputCoverage{cargo("api"), cargo("web")}}}
	want := []string{"--evidence each file behind a caveat row such as Cargo.lock ×2"}
	if got := tryRows(renderWith(t, consoleReporter{}, d)); !slices.Equal(got, want) {
		t.Errorf("TRY = %q, want %q", got, want)
	}
	d.Evidence = true
	if got := tryRows(renderWith(t, consoleReporter{}, d)); got != nil {
		t.Errorf("under --evidence, TRY = %q, want none", got)
	}

	// Ten groups of another kind ahead of it, and a row ahead of it in its own group, so the folded
	// row is past the cut: every group keeps its first row, and nothing more fits.
	d.Evidence = false
	for i := range d.Run.Inputs {
		d.Run.Inputs[i].Unread = append([]engine.UnreadInput{{Repository: d.Run.Inputs[i].Component, Path: "go.mod",
			Reason: "no packages read"}}, d.Run.Inputs[i].Unread...)
	}
	for i := range errorRowsShown {
		d.Uncovered = append(d.Uncovered, Gap{Component: fmt.Sprintf("c%02d", i), Surface: "hosts", Controls: []string{"tls"}})
	}
	if got := tryRows(renderWith(t, consoleReporter{}, d)); slices.ContainsFunc(got, func(r string) bool { return strings.HasPrefix(r, "--evidence") }) {
		t.Errorf("a folded row past the cut is offered --evidence: %q", got)
	}
}

// The block's header fits in a hundred columns whatever the gate says, and no longer points at
// --evidence, which TRY offers where a row stands for several files.
func TestCaveatsHeaderFitsAHundredColumns(t *testing.T) {
	for name, d := range map[string]Data{"nothing fails": {Uncovered: failingCaveatData().Uncovered}, "failing": failingCaveatData()} {
		header, _, _ := consoleCaveats(t, renderWith(t, consoleReporter{}, d))
		if n := utf8.RuneCountInString(header); n > 100 || strings.Contains(header, "--evidence") {
			t.Errorf("%s: header is %d columns: %q", name, n, header)
		}
	}
}

// One repository two components share fails once per component's job, with one message. It is
// still said once, by target, and not again under the control with a count of the jobs.
func TestATargetTwoComponentsShareIsNotRepeatedUnderItsControl(t *testing.T) {
	const lib = "https://github.com/acme/lib"
	msg := "trivy-fs: git clone " + lib + ": exit status 128: remote: Repository not found."
	d := Data{
		Run: engine.Result{
			Controls:   map[string]plugin.ControlResult{"sca": {Report: sarif.Report{}}},
			ScanErrors: map[string][]string{"sca": {msg, msg}},
			Stats: engine.Stats{Failures: []engine.Unscanned{
				{Control: "sca", Component: "api", Kind: "repository", Target: lib, Detail: msg},
				{Control: "sca", Component: "web", Kind: "repository", Target: lib, Detail: msg},
			}},
			Targets: []engine.TargetOutcome{failedRepository(lib, "api", "web")},
		},
		Verdict: norn.Result{Verdict: norn.Fail, Controls: []norn.ControlOutcome{{Control: "sca", Verdict: norn.Pass}}},
	}
	out := renderWith(t, consoleReporter{}, d)
	if strings.Contains(out, "(2 jobs)") || strings.Count(out, "acme/lib") != 1 {
		t.Errorf("the shared repository is repeated:\n%s", out)
	}
}

// failingCaveatData is the run TestCaveatsGatherEveryShortfallThatDoesNotFail reads, with a gate
// that fails on both kinds of unread.
func failingCaveatData() Data {
	return Data{
		FailOnCaveats:     []saga.CaveatKind{saga.CaveatUnreadChecks, saga.CaveatUnreadFiles},
		FailOnCaveatsFrom: "config.gate.failOnCaveats",
		Uncovered:         []Gap{{Component: "web", Surface: "hosts", Controls: []string{"dast", "headers", "tls"}}},
		Run: engine.Result{
			Skipped: []engine.SkippedJob{{Control: "kubernetes", Scanner: "kube-bench-job", Component: "payments",
				Reason: "audits the whole cluster and cannot be narrowed to namespace payments"}},
			Inputs: []engine.InputCoverage{{Component: "api", Control: "sca", Unread: []engine.UnreadInput{
				{Repository: "https://github.com/acme/api", Path: "go.mod", Reason: "no packages read"}}}},
			UnreadChecks: []engine.UnreadChecks{{Component: "platform", Control: "cloud", Group: "compute",
				Checks: []string{"compute_instance_public_ip"}, Reason: "denied compute.instances.list"}},
		},
	}
}

// The caveats the gate fails on stay in the one block, marked where they sit, and the heading says
// how many and under which setting. The others line up under them unmarked.
func TestCaveatsTheGateFailsOnAreMarkedWhereTheySit(t *testing.T) {
	out := renderWith(t, consoleReporter{}, failingCaveatData())
	header, groups, _ := consoleCaveats(t, out)
	if want := "CAVEATS  2 fail the run · config.gate.failOnCaveats: unread-checks, unread-files"; header != want {
		t.Errorf("header = %q, want %q", header, want)
	}
	want := []consoleCaveatGroup{
		{heading: "not-checked · web", rows: []string{"hosts controls off: dast, headers, tls"}},
		{heading: "not-measured · payments", rows: []string{"kube-bench-job audits the whole cluster and cannot be narrowed to namespace payments"}},
		{heading: "unread-files · sca · api", marked: true, rows: []string{"go.mod no packages read"}},
		{heading: "unread-checks · platform", marked: true, rows: []string{"compute 1 check unread · denied compute.instances.list"}},
	}
	if !reflect.DeepEqual(groups, want) {
		t.Errorf("groups = %+v\nwant %+v:\n%s", groups, want, out)
	}
	// The unmarked headings keep the mark's two columns, so every kind starts in one column.
	for _, line := range []string{"\n    not-checked · web\n", "\n  ✗ unread-files · sca · api\n", "\n      go.mod  no packages read\n"} {
		if !strings.Contains(out, line) {
			t.Errorf("missing the line %q:\n%s", line, out)
		}
	}
	if strings.Contains(out, "ERRORS") {
		t.Errorf("a caveat moved into the errors:\n%s", out)
	}

	one := failingCaveatData()
	one.FailOnCaveats, one.FailOnCaveatsFrom = []saga.CaveatKind{saga.CaveatNotChecked}, "--fail-on-caveats"
	if out := renderWith(t, consoleReporter{}, one); !strings.Contains(out, "CAVEATS  1 fails the run · --fail-on-caveats: not-checked") {
		t.Errorf("one failing caveat, named by the flag:\n%s", out)
	}

	accepted := failingCaveatData()
	accepted.AcceptedErrors = true
	if out := renderWith(t, consoleReporter{}, accepted); !strings.Contains(out, "CAVEATS  2 accepted by --allow-scan-errors · config.gate.failOnCaveats") {
		t.Errorf("accepted caveats:\n%s", out)
	}

	// A gate listing a kind the run has none of reads as a run with nothing failing.
	none := failingCaveatData()
	none.FailOnCaveats = []saga.CaveatKind{saga.CaveatNotMeasured}
	none.Run.Skipped = nil
	if out := renderWith(t, consoleReporter{}, none); !strings.Contains(out, "CAVEATS  do not fail the run") || strings.Contains(out, "✗") {
		t.Errorf("nothing failing should read as it always did:\n%s", out)
	}
}

func TestFailedCaveatsAreTheKindsTheGateLists(t *testing.T) {
	got := FailedCaveats(failingCaveatData())
	if len(got) != 2 || got[0].Component != "api" || got[0].Kind != saga.CaveatUnreadFiles ||
		got[1].Component != "platform" || got[1].Kind != saga.CaveatUnreadChecks {
		t.Errorf("FailedCaveats = %+v, want api's file and platform's checks", got)
	}
	if got := FailedCaveats(Data{Uncovered: failingCaveatData().Uncovered}); len(got) != 0 {
		t.Errorf("with no setting, FailedCaveats = %+v, want none", got)
	}
}

// A component with a caveat the gate fails on reads FAIL in every format, and so does the control the
// caveat names, though neither found anything past the gate. ERROR is kept for a target no scanner
// read: a reader takes it to mean a scanner broke, and looks for one. The row says nothing more: the
// Caveats section lists the caveats, and a row naming each unread file grows with the tree. Under
// --allow-scan-errors the caveat fails nothing, and both read pass.
func TestAComponentWithAFailingCaveatReadsFail(t *testing.T) {
	d := failingCaveatData()
	d.Components = []ComponentVerdict{
		{Name: "api", FailedCaveats: FailedCaveats(d)[:1]},
		{Name: "web"},
		{Name: "batch", Unscanned: []engine.Unscanned{{Kind: "repository", Target: "https://github.com/acme/batch"}}},
	}
	d.Verdict.Controls = []norn.ControlOutcome{{Control: "sca", Verdict: norn.Pass}, {Control: "sast", Verdict: norn.Pass}}
	console := renderWith(t, consoleReporter{}, d)
	for _, want := range []string{"api    FAIL", "web    pass", "batch  ERROR", "sca   FAIL", "sast  pass"} {
		if !strings.Contains(console, want) {
			t.Errorf("console has no %q:\n%s", want, console)
		}
	}
	md := renderWith(t, markdownReporter{}, d)
	for _, want := range []string{"**api** · public (assumed) · critical (assumed) · **FAIL**", "| batch | public (assumed) | critical (assumed) | **ERROR** |", "| sca | **FAIL** · 1 file unread |", "| sast | pass |"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown has no %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "| unread-files go.mod") {
		t.Errorf("markdown names the caveat on the row:\n%s", md)
	}
	html := renderWith(t, htmlReporter{}, d)
	if strings.Contains(html, `class="gap" href="#caveats"`) || strings.Count(html, `<td class="outcome"><span class="err">FAIL</span></td>`) != 1 ||
		strings.Count(html, `<td class="outcome"><span class="err">ERROR</span></td>`) != 1 {
		t.Errorf("html: api should read FAIL and batch ERROR, and say nothing more about the caveat")
	}
	if !strings.Contains(html, `<li class="ctl bad">`) && !strings.Contains(html, `<span class="ctl-verdict"><span class="err">FAIL</span>`) {
		t.Errorf("html: sca should read FAIL")
	}

	d.AcceptedErrors = true
	console = renderWith(t, consoleReporter{}, d)
	for _, want := range []string{"api    pass", "sca   pass"} {
		if !strings.Contains(console, want) {
			t.Errorf("accepted: console has no %q:\n%s", want, console)
		}
	}
	if got := joinNotes("", "b"); got != "b" {
		t.Errorf("joinNotes = %q", got)
	}
	if got := joinNotes("a", ""); got != "a" {
		t.Errorf("joinNotes = %q", got)
	}
	if got := joinNotes("a", "b"); got != "a · b" {
		t.Errorf("joinNotes = %q", got)
	}
}

// report.json carries the setting on the gate and the caveats it failed.
func TestReportJSONCarriesFailedCaveats(t *testing.T) {
	out := renderWith(t, jsonReporter{}, failingCaveatData())
	for _, want := range []string{`"failOnCaveats": [`, `"unread-checks"`, `"failedCaveats": [`, `"what": "go.mod"`, `"kind": "unread-files"`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in report.json:\n%s", want, out)
		}
	}
}

// report.json, written by the json reporter as a publisher writes it, carries the gate on new
// findings and the comparison the run made, from the same settings the command resolved.
func TestReportJSONCarriesTheGateOnNewFindings(t *testing.T) {
	d := failingCaveatData()
	d.Gate.FailOnNew = "P2"
	d.Gate.New = &skald.NewFindings{
		Base:       []sarif.RepositoryRef{{URL: "https://example.com/api.git", Revision: "3f2a9c1"}},
		Introduced: []sarif.Result{{RuleID: "CVE-1", Priority: "P2"}},
		Tripped:    []sarif.Result{{RuleID: "CVE-1", Priority: "P2"}},
	}
	out := renderWith(t, jsonReporter{}, d)
	for _, want := range []string{`"failOnNew": "P2"`, `"commit": "3f2a9c1"`, `"p2": 1`, `"verdict": "fail"`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in report.json:\n%s", want, out)
		}
	}
}

// An imported file that states no commit is a caveat, once however many controls read it, and so is
// one whose descriptor named a commit that could not bind it; a bound file and another scanner's
// provenance are not.
func TestAnUnboundImportIsACaveat(t *testing.T) {
	imported := func(file, commit string) sarif.Provenance {
		return sarif.Provenance{Tool: plugin.ImportScanner, Fields: []sarif.Field{
			{Key: "file", Value: file}, {Key: "commit", Value: commit}, {Key: "component", Value: "web"}}}
	}
	unbound := imported("reports/codeql.sarif", "not stated")
	d := Data{
		FailOnCaveats:     []saga.CaveatKind{saga.CaveatUnboundImports},
		FailOnCaveatsFrom: "config.gate.failOnCaveats",
		Run: engine.Result{Controls: map[string]plugin.ControlResult{
			"sast": {Report: sarif.Report{Provenance: []sarif.Provenance{
				unbound, imported("reports/semgrep.sarif", "0123456789ab"),
				imported("reports/bandit.sarif", "not stated, ${{ GITHUB_SHA }} is not set"),
				{Tool: "gosec", Fields: []sarif.Field{{Key: "commit", Value: "not stated"}}}}}},
			"sca": {Report: sarif.Report{Provenance: []sarif.Provenance{unbound}}},
		}},
	}
	got := FailedCaveats(d)
	if len(got) != 2 || got[0].Component != "web" || got[0].Kind != saga.CaveatUnboundImports || got[1].Kind != saga.CaveatUnboundImports {
		t.Fatalf("FailedCaveats = %+v, want web's two unbound imports", got)
	}
	out := renderWith(t, consoleReporter{}, d)
	for _, file := range []string{"reports/codeql.sarif", "reports/bandit.sarif"} {
		if !strings.Contains(out, file) {
			t.Errorf("want the unbound file %s listed:\n%s", file, out)
		}
	}
	if strings.Contains(out, "reports/semgrep.sarif") {
		t.Errorf("want the bound file not listed:\n%s", out)
	}
}

// A service's alerts that name no commit, as Dependabot's never do, are an unbound import named by the
// service, with the sentence the import gave for why and no file for a location to point at.
func TestAnUnboundSourceIsACaveatWithNoLocation(t *testing.T) {
	d := Data{Run: engine.Result{Controls: map[string]plugin.ControlResult{
		"sca": {Report: sarif.Report{Provenance: []sarif.Provenance{{Tool: plugin.ImportScanner, Fields: []sarif.Field{
			{Key: "source", Value: "Dependabot alerts for acme/api"}, {Key: "commit", Value: "not stated · Dependabot alerts name no commit"},
			{Key: "component", Value: "api"}},
			Detail: []sarif.Field{{Key: sarif.ImportUnbound, Value: "Dependabot alerts describe the default branch, not this commit"}}}}}},
	}}}
	var found bool
	for _, c := range caveats(d) {
		if c.key == saga.CaveatUnboundImports {
			found = true
			if c.what != "Dependabot" || len(c.locations) != 0 || c.detail != "Dependabot alerts describe the default branch, not this commit" {
				t.Errorf("caveat %+v, want the service named, its sentence and no location", c)
			}
		}
	}
	if !found {
		t.Error("no unbound-imports caveat")
	}
}

// The analyses an import of GitHub's alerts found at another commit are named in what it was measured
// against only with the evidence, the commit field counting them either way.
func TestTheAnalysesElsewhereAreNamedWithTheEvidence(t *testing.T) {
	d := Data{Run: engine.Result{Controls: map[string]plugin.ControlResult{
		"sast": {Report: sarif.Report{Provenance: []sarif.Provenance{{Tool: plugin.ImportScanner, Fields: []sarif.Field{
			{Key: "commit", Value: "not stated · 1 of 2 analyses last ran at another commit; this run reads cc4899689bce"},
			{Key: sarif.ImportAnalysesElsewhere, Value: "Scorecard (supply-chain/local) last ran at another commit"}}}}}},
	}}}
	if got := provenanceLines(d)[0].Detail; strings.Contains(got, "analyses: Scorecard") || !strings.Contains(got, "1 of 2 analyses") {
		t.Errorf("without the evidence %q", got)
	}
	d.Evidence = true
	if got := provenanceLines(d)[0].Detail; !strings.Contains(got, "analyses: Scorecard (supply-chain/local)") {
		t.Errorf("with the evidence %q", got)
	}
}
