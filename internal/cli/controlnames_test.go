package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/builtins"
	"github.com/draugr-dev/draugr/pkg/config"
	"github.com/draugr-dev/draugr/pkg/saga"
)

func TestCheckControlNamesAcceptsWhatIsRegistered(t *testing.T) {
	reg := builtins.Registry()
	m := &saga.Model{
		Config: saga.Config{
			Controls: map[string]saga.ControllerSettings{
				"sca": {"enabled": true}, "licenses": {"enabled": true},
				"kubernetes": {"enabled": true},
			},
			// A threshold for a control that is not enabled here is fine: a descriptor may be
			// shared, and the name is real either way.
			Gate: &saga.GateConfig{Controls: map[string]string{"secrets": "error"}},
		},
		Components: []saga.Component{
			{Name: "app", Controls: map[string]saga.ControllerSettings{"iac": {"enabled": true}}},
		},
	}
	if err := checkControlNames(reg, m); err != nil {
		t.Errorf("rejected a valid descriptor: %v", err)
	}
}

func TestCheckControlNamesRejectsTypos(t *testing.T) {
	reg := builtins.Registry()
	cases := []struct {
		name  string
		model *saga.Model
		where string
	}{
		{
			"config.controls",
			&saga.Model{Config: saga.Config{
				Controls: map[string]saga.ControllerSettings{"scaa": {"enabled": true}}}},
			"config.controls",
		},
		{
			"config.gate.controls",
			&saga.Model{Config: saga.Config{
				Gate: &saga.GateConfig{Controls: map[string]string{"iaac": "error"}}}},
			"config.gate.controls",
		},
		{
			"per-component controls",
			&saga.Model{Components: []saga.Component{
				{Name: "web", Controls: map[string]saga.ControllerSettings{"secrit": {"enabled": true}}}}},
			`components["web"].controls`,
		},
		{
			"an issue publisher's select",
			&saga.Model{Config: saga.Config{Publishers: []saga.PublisherConfig{
				{Kind: "file"},
				{Kind: "github-issue", Select: &saga.PublisherSelect{Controls: []string{"sast", "secrit"}}}}}},
			"config.publishers[1].select.controls",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := checkControlNames(reg, c.model)
			if err == nil {
				t.Fatal("accepted a control name that does not exist")
			}
			if !strings.Contains(err.Error(), c.where) {
				t.Errorf("error does not say where: %v", err)
			}
			// The suggestion is most of the value: without it the reader is scanning a list.
			if !strings.Contains(err.Error(), "did you mean") {
				t.Errorf("no suggestion offered: %v", err)
			}
			if !strings.Contains(err.Error(), "draugr controls") {
				t.Errorf("does not say how to see the real list: %v", err)
			}
		})
	}
}

func TestCheckControlNamesReportsEveryMistake(t *testing.T) {
	// One per re-run would make fixing three typos a three-round trip.
	m := &saga.Model{Config: saga.Config{
		Controls: map[string]saga.ControllerSettings{"scaa": {}, "imagez": {}},
		Gate:     &saga.GateConfig{Controls: map[string]string{"iaac": "error"}},
	}}
	err := checkControlNames(builtins.Registry(), m)
	if err == nil {
		t.Fatal("accepted three bad names")
	}
	for _, want := range []string{"scaa", "imagez", "iaac"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q not reported: %v", want, err)
		}
	}
}

func TestNearestControlDoesNotGuessWildly(t *testing.T) {
	known := map[string]bool{}
	for _, c := range builtins.Registry().Controllers() {
		known[c.Info().Name] = true
	}
	if got := nearestName("iaac", known); got != "iac" {
		t.Errorf("nearestName(iaac) = %q, want iac", got)
	}
	if got := nearestName("SCAA", known); got != "sca" {
		t.Errorf("case should not defeat the suggestion: %q", got)
	}
	// A name with nothing close gets no suggestion. Pointing somewhere wrong is worse than
	// pointing nowhere, the reader trusts it and edits the wrong line.
	for _, wild := range []string{"kubernetes-posture", "zzzzzzzz", ""} {
		if got := nearestName(wild, known); got != "" {
			t.Errorf("nearestName(%q) guessed %q", wild, got)
		}
	}
}

func TestCheckControlNamesEmptyModel(t *testing.T) {
	if err := checkControlNames(builtins.Registry(), &saga.Model{}); err != nil {
		t.Errorf("a descriptor naming no controls is not wrong: %v", err)
	}
}

func TestCheckControlNamesRejectsUnknownScannerKeys(t *testing.T) {
	// A key naming no scanner, accepted and ignored, is how a descriptor that disables a scanner
	// runs it anyway. Rejecting any wrong key. For any reason. Is also what makes per-rename
	// migration entries unnecessary: every one of them says what the control actually accepts.
	m := &saga.Model{Config: saga.Config{Controls: map[string]saga.ControllerSettings{
		"headers": {"enabled": true, "httpHeaders": saga.ControllerSettings{"enabled": false}},
	}}}
	err := checkControlNames(builtins.Registry(), m)
	if err == nil {
		t.Fatal("a key naming no scanner was accepted")
	}
	for _, want := range []string{"httpHeaders", "not a scanner", "draugrHeaders"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should mention %q: %v", want, err)
		}
	}
}

func TestCheckControlNamesAcceptsRealScannerKeys(t *testing.T) {
	m := &saga.Model{Config: saga.Config{Controls: map[string]saga.ControllerSettings{
		"headers":    {"enabled": true, "draugrHeaders": saga.ControllerSettings{"enabled": false}},
		"sast":       {"semgrep": saga.ControllerSettings{"config": "p/default"}, "gosec": saga.ControllerSettings{"enabled": true}},
		"kubernetes": {"draugrK8sPolicies": saga.ControllerSettings{"enabled": true}},
	}}}
	if err := checkControlNames(builtins.Registry(), m); err != nil {
		t.Errorf("rejected valid scanner keys: %v", err)
	}
}

func TestCheckControlNamesAcceptsTheOptionsAControlDeclares(t *testing.T) {
	// `deny` and `warn` belong to the licenses control rather than to either of its scanners,
	// and both are lists. Nothing about their shape marks them as settings, so the control
	// declares them and this check reads that declaration.
	m := &saga.Model{Config: saga.Config{Controls: map[string]saga.ControllerSettings{
		"licenses": {"enabled": true, "deny": []any{"AGPL-3.0-only"}, "warn": []any{"MPL-2.0"}},
	}}}
	if err := checkControlNames(builtins.Registry(), m); err != nil {
		t.Errorf("a declared control option was rejected: %v", err)
	}
}

// A setting that exists is not a setting that works. `deny` spelled correctly and given a string
// reads as a license policy, resolves to an empty list, and leaves the gate it was written to
// apply unapplied, on a green run.
func TestCheckControlNamesChecksWhatAControlSettingSays(t *testing.T) {
	m := &saga.Model{Config: saga.Config{Controls: map[string]saga.ControllerSettings{
		"licenses": {"enabled": true, "deny": "AGPL-3.0-only"},
	}}}
	err := checkControlNames(builtins.Registry(), m)
	if err == nil {
		t.Fatal("a policy of the wrong shape was accepted and would have denied nothing")
	}
	for _, want := range []string{"deny", "array", "string"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should name the setting and both shapes, got: %v", err)
		}
	}
}

// The same on a component, which is where a team narrows the organization's policy and where a
// silent one would be hardest to notice.
func TestCheckControlNamesChecksAComponentsControlSettings(t *testing.T) {
	m := &saga.Model{Components: []saga.Component{{
		Name: "web",
		Controls: map[string]saga.ControllerSettings{
			"licenses": {"deny": "AGPL-3.0-only"},
		},
	}}}
	err := checkControlNames(builtins.Registry(), m)
	if err == nil {
		t.Fatal("a component's policy of the wrong shape was accepted")
	}
	if !strings.Contains(err.Error(), `components["web"]`) {
		t.Errorf("error should name the component: %v", err)
	}
}

func TestCheckControlNamesRejectsAKeyThatIsNeitherScannerNorOption(t *testing.T) {
	// Shape used to decide this, and a list was assumed to be a control-level option. So a key
	// that named nothing at all was accepted, and the descriptor claimed a decision it was not
	// making.
	m := &saga.Model{Config: saga.Config{Controls: map[string]saga.ControllerSettings{
		"licenses": {"enabled": true, "forbidden": []any{"GPL-3.0-only"}},
	}}}
	err := checkControlNames(builtins.Registry(), m)
	if err == nil {
		t.Fatal("a key that is neither a scanner nor a setting was accepted")
	}
	for _, want := range []string{"forbidden", "trivyLicense", "deny"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should name %q so the reader can see both lists: %v", want, err)
		}
	}
}

func TestCheckControlNamesRejectsAScannerList(t *testing.T) {
	// `controllers.<control>.scanners` was a real key until 0.29.0 and is still the natural
	// guess. It validated clean and enabled nothing.
	m := &saga.Model{Config: saga.Config{Controls: map[string]saga.ControllerSettings{
		"sast": {"enabled": true, "scanners": []any{"gosec"}},
	}}}
	err := checkControlNames(builtins.Registry(), m)
	if err == nil {
		t.Fatal("a list of scanner names was accepted and would have run none of them")
	}
	if !strings.Contains(err.Error(), "under their own name") {
		t.Errorf("error should say what to write instead: %v", err)
	}
}

func TestCheckControlNamesRejectsAScannerGivenAValue(t *testing.T) {
	// `gosec: true` reads as "enable gosec" and enables nothing, because only a block is read.
	m := &saga.Model{Config: saga.Config{Controls: map[string]saga.ControllerSettings{
		"sast": {"enabled": true, "gosec": true},
	}}}
	err := checkControlNames(builtins.Registry(), m)
	if err == nil {
		t.Fatal("a scanner given a scalar was accepted and would not have run")
	}
	if !strings.Contains(err.Error(), "enabled: true") {
		t.Errorf("error should show the block form: %v", err)
	}
}

func TestCheckControlNamesChecksComponentScannerKeys(t *testing.T) {
	m := &saga.Model{Components: []saga.Component{{
		Name:     "web",
		Controls: map[string]saga.ControllerSettings{"tls": {"tlsProbe": saga.ControllerSettings{"enabled": true}}},
	}}}
	err := checkControlNames(builtins.Registry(), m)
	if err == nil {
		t.Fatal("a component's own block went unchecked")
	}
	if !strings.Contains(err.Error(), "draugrTls") {
		t.Errorf("error should name the real key: %v", err)
	}
}

func TestCheckControlNamesRejectsAnOptionTheScannerDoesNotTake(t *testing.T) {
	// The engine checks this too, when it plans the run, but by then the descriptor has passed
	// `draugr validate`, been merged, and is failing in a pipeline. Validate is the cheap place.
	m := &saga.Model{Config: saga.Config{Controls: map[string]saga.ControllerSettings{
		"secrets": {"enabled": true, "gitleaks": saga.ControllerSettings{"severity": "high"}},
	}}}
	err := checkControlNames(builtins.Registry(), m)
	if err == nil {
		t.Fatal("an option gitleaks does not read was accepted")
	}
	for _, want := range []string{"gitleaks", `"severity"`, "controls --options"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should mention %q: %v", want, err)
		}
	}
}

func TestCheckControlNamesRejectsAWrongTypedOption(t *testing.T) {
	m := &saga.Model{Config: saga.Config{Controls: map[string]saga.ControllerSettings{
		"tls": {"draugrTls": saga.ControllerSettings{"expiryWarnDays": "thirty"}},
	}}}
	err := checkControlNames(builtins.Registry(), m)
	if err == nil {
		t.Fatal("a string where an integer belongs was accepted")
	}
	if !strings.Contains(err.Error(), "expiryWarnDays") {
		t.Errorf("error should name the option: %v", err)
	}
}

func TestCheckControlNamesAcceptsDeclaredOptionsAndTheEnabledFlag(t *testing.T) {
	// `enabled` is the reserved flag, not one of the scanner's own options: a schema with
	// additionalProperties:false would reject it if it reached the validator.
	m := &saga.Model{Config: saga.Config{Controls: map[string]saga.ControllerSettings{
		"tls":      {"draugrTls": saga.ControllerSettings{"enabled": true, "expiryWarnDays": 21}},
		"licenses": {"trivyLicense": saga.ControllerSettings{"deny": []any{"AGPL-3.0-only"}}},
	}}}
	if err := checkControlNames(builtins.Registry(), m); err != nil {
		t.Errorf("rejected a valid block: %v", err)
	}
}

// An `enabled` that is not true or false is refused wherever a block can hold one, in a descriptor
// and in draugr.config.yaml, with one message. The run would read it as some other answer.
func TestAnEnabledThatIsNotABooleanIsRefused(t *testing.T) {
	controls := func() map[string]saga.ControllerSettings {
		return map[string]saga.ControllerSettings{
			"sast": {"enabled": "maybe", "gosec": map[string]any{"enabled": "true"}},
			"tls":  {"enabled": true, "draugrTls": map[string]any{"enabled": 1}},
		}
	}
	m := &saga.Model{
		Config: saga.Config{Controls: controls()},
		Components: []saga.Component{
			{Name: "web", Controls: map[string]saga.ControllerSettings{"secrets": {"enabled": []any{true}}}},
			{Name: "api", Controls: map[string]saga.ControllerSettings{"iac": {"enabled": false}}},
		},
	}
	err := checkControlNames(builtins.Registry(), m)
	if err == nil {
		t.Fatal("four flags that are not true or false were accepted")
	}
	// Every line says what the key accepts, so no closing line sends the reader elsewhere.
	want := strings.Join([]string{
		`config.controls.sast.enabled: expected true or false, got "maybe"`,
		`config.controls.sast.gosec.enabled: expected true or false, got "true"`,
		`config.controls.tls.draugrTls.enabled: expected true or false, got 1`,
		`components["web"].controls.secrets.enabled: expected true or false, got a list`,
	}, "\n")
	if err.Error() != want {
		t.Errorf("descriptor:\n got %s\nwant %s", err, want)
	}

	// draugr.config.yaml, through the same checker, in the same words under its own key path.
	err = checkConfig(builtins.Registry(), "draugr.config.yaml", config.File{Controls: controls()})
	var p *config.Problems
	if !errors.As(err, &p) {
		t.Fatalf("config: %v", err)
	}
	if got, want := strings.Join(p.List, "\n"), strings.Join([]string{
		`controls.sast.enabled: expected true or false, got "maybe"`,
		`controls.sast.gosec.enabled: expected true or false, got "true"`,
		`controls.tls.draugrTls.enabled: expected true or false, got 1`,
	}, "\n"); got != want {
		t.Errorf("config:\n got %s\nwant %s", got, want)
	}
	if p.Hint != "" {
		t.Errorf("config hint = %q, want none", p.Hint)
	}
}

// A report holding another kind of problem as well keeps its closing line, which that problem needs.
func TestAnEnabledProblemBesideAMisspelledControlKeepsTheHint(t *testing.T) {
	m := &saga.Model{Config: saga.Config{Controls: map[string]saga.ControllerSettings{
		"sast": {"enabled": map[string]any{"on": true}},
		"scaa": {},
	}}}
	err := checkControlNames(builtins.Registry(), m)
	if err == nil {
		t.Fatal("accepted a misspelled control")
	}
	for _, want := range []string{"got a mapping", `"scaa" is not a control`, "run `draugr controls`"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should hold %q:\n%v", want, err)
		}
	}
}

func TestReachabilityAnalyzerInAScannerBlockSaysWhereItGoes(t *testing.T) {
	// Names something real, in the wrong place. "not a scanner" would send the reader hunting a
	// typo they did not make.
	model := &saga.Model{Config: saga.Config{Controls: map[string]saga.ControllerSettings{
		"sca": {"govulncheck": saga.ControllerSettings{"enabled": true}},
	}}}
	err := checkControlNames(builtins.Registry(), model)
	if err == nil {
		t.Fatal("want an error for an analyzer named as a scanner")
	}
	for _, want := range []string{"decides reachability", "config.reachability", "analyzers: [govulncheck]"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

func TestUnknownReachabilityAnalyzerIsRejected(t *testing.T) {
	// A descriptor saying findings will be ranked by reachability, that silently are not, is the
	// same failure as naming a control this build cannot run.
	model := &saga.Model{Config: saga.Config{
		Reachability: &saga.ReachabilityConfig{Analyzers: []string{"govulnchek"}},
	}}
	err := checkControlNames(builtins.Registry(), model)
	if err == nil {
		t.Fatal("want an error for an analyzer this build does not have")
	}
	if !strings.Contains(err.Error(), "did you mean \"govulncheck\"?") {
		t.Errorf("error %q does not suggest the near miss", err)
	}
}

func TestKnownReachabilityAnalyzerIsAccepted(t *testing.T) {
	model := &saga.Model{Config: saga.Config{
		Reachability: &saga.ReachabilityConfig{Analyzers: []string{"govulncheck"}},
	}}
	if err := checkControlNames(builtins.Registry(), model); err != nil {
		t.Fatalf("valid descriptor rejected: %v", err)
	}
}

// A descriptor written for an earlier release names the control by its old name. It is refused,
// and the error names the current one rather than guessing from spelling, which here would find
// nothing: the two names share no letters worth matching.
func TestARenamedControlNamesItsReplacement(t *testing.T) {
	m := &saga.Model{Config: saga.Config{Controls: map[string]saga.ControllerSettings{
		"infrastructure": {"enabled": true},
	}}}
	err := checkControlNames(builtins.Registry(), m)
	if err == nil {
		t.Fatal("config.controls.infrastructure was accepted")
	}
	if !strings.Contains(err.Error(), `"infrastructure" is not a control this build of Draugr provides, it is "kubernetes" now`) {
		t.Errorf("error does not name the replacement: %v", err)
	}
}

func TestControlsArgumentNamesARenamedControl(t *testing.T) {
	cmd := newControlsCommand()
	cmd.SetOut(&strings.Builder{})
	cmd.SetArgs([]string{"infrastructure"})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), `it is "kubernetes" now`) {
		t.Errorf("draugr controls infrastructure: %v, want the replacement named", err)
	}
}

// A problem a control's own Validate finds names where it is and why it fails, so it closes with no
// pointer to the option list, which would not help with it; and it is printed once however many
// components inherit the setting.
func TestAControlsOwnRefusalIsPrintedOnceWithNoOptionsHint(t *testing.T) {
	signer := saga.ControllerSettings{"name": "chainguard", "images": []any{"cgr.dev/*"},
		"keyless": saga.ControllerSettings{"issuer": "https://token.actions.githubusercontent.com"}}
	m := &saga.Model{
		Config: saga.Config{Controls: map[string]saga.ControllerSettings{"provenance": {"signers": []any{signer}}}},
		Components: []saga.Component{
			{Name: "api", Images: []saga.Image{{Image: "cgr.dev/chainguard/static"}}},
			{Name: "web", Images: []saga.Image{{Image: "cgr.dev/chainguard/node"}}},
		},
	}
	err := checkControlNames(builtins.Registry(), m)
	if err == nil {
		t.Fatal("a signer with no identity was accepted")
	}
	if n := strings.Count(err.Error(), "declares no identity"); n != 1 {
		t.Errorf("the refusal is printed %d times, want once:\n%v", n, err)
	}
	if strings.Contains(err.Error(), "draugr controls") {
		t.Errorf("a control's own refusal closes with a hint that does not apply:\n%v", err)
	}
}
