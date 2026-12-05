package engine

import (
	"context"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// effectScanner is a scanner that declares whatever effects a test needs.
type effectScanner struct {
	name    string
	effects []plugin.Effect
	ran     *bool
}

func (s effectScanner) Info() plugin.ScannerInfo {
	return plugin.ScannerInfo{
		Name:        s.name,
		Controls:    []string{"images"},
		TargetKinds: []plugin.TargetKind{plugin.TargetImage},
		Effects:     s.effects,
	}
}

func (s effectScanner) Scan(context.Context, plugin.Target, plugin.Config) (sarif.Report, error) {
	if s.ran != nil {
		*s.ran = true
	}
	return sarif.Report{Tool: s.name}, nil
}

// effectController plans one job for the scanner under test per image the component lists.
type effectController struct{ scanner string }

func (c effectController) Info() plugin.ControllerInfo {
	return plugin.ControllerInfo{Name: "images", Scope: plugin.ScopeComponent, DefaultScanners: []string{c.scanner}}
}

func (c effectController) Plan(_ saga.Model, comp *saga.Component) ([]plugin.ScanJob, error) {
	if comp == nil {
		return nil, nil
	}
	var jobs []plugin.ScanJob
	for _, img := range comp.Images {
		jobs = append(jobs, plugin.ScanJob{Scanner: c.scanner, Target: plugin.ImageTarget{Ref: img.Image}})
	}
	return jobs, nil
}

func (c effectController) Aggregate(reports []sarif.Report) (plugin.ControlResult, error) {
	return plugin.ControlResult{Control: "images", Report: sarif.Merge(reports...)}, nil
}

func effectModel(allow ...string) saga.Model {
	return saga.Model{
		Config: saga.Config{
			Controls:     map[string]saga.ControllerSettings{"images": {"enabled": true}},
			AllowEffects: saga.EffectPermissions(allow),
		},
		Components: []saga.Component{{Name: "app", Images: []saga.Image{{Image: "alpine:3"}}}},
	}
}

func effectEngine(t *testing.T, s plugin.Scanner, opts ...Option) *Engine {
	t.Helper()
	reg := NewRegistry()
	reg.RegisterController(effectController{scanner: s.Info().Name})
	reg.RegisterScanner(s)
	return New(reg, opts...)
}

// The point of the whole mechanism: a scanner that would change the target does not get to,
// until someone has said it may.
func TestScannerWithUnacceptedEffectDoesNotRun(t *testing.T) {
	var ran bool
	s := effectScanner{
		name: "creates-things",
		ran:  &ran,
		effects: []plugin.Effect{{
			Kind: plugin.EffectMutate, Detail: "creates a Job in the cluster",
		}},
	}
	_, err := effectEngine(t, s).Run(context.Background(), effectModel())
	if err == nil {
		t.Fatal("expected the run to refuse a scanner with an unaccepted effect")
	}
	if ran {
		t.Error("the scanner ran despite its effect not being accepted")
	}
	// The refusal has to say what would have happened and how to allow it; a block nobody can
	// act on is its own dead end.
	for _, want := range []string{"creates a Job in the cluster", "allowEffects", "--allow-effects"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should contain %q, got: %v", want, err)
		}
	}
}

func TestAcceptingAnEffectInTheSagaLetsItRun(t *testing.T) {
	var ran bool
	s := effectScanner{
		name: "creates-things", ran: &ran,
		effects: []plugin.Effect{{Kind: plugin.EffectMutate, Detail: "creates a Job"}},
	}
	if _, err := effectEngine(t, s).Run(context.Background(), effectModel("mutate")); err != nil {
		t.Fatalf("accepted effect should run: %v", err)
	}
	if !ran {
		t.Error("the scanner did not run")
	}
}

// --allow-effects is the one-off equivalent of the reviewed setting.
func TestAcceptingAnEffectByFlagLetsItRun(t *testing.T) {
	var ran bool
	s := effectScanner{
		name: "needs-root", ran: &ran,
		effects: []plugin.Effect{{Kind: plugin.EffectPrivilege, Detail: "reads the host filesystem"}},
	}
	e := effectEngine(t, s, WithAllowedEffects([]string{"privilege"}))
	if _, err := e.Run(context.Background(), effectModel()); err != nil {
		t.Fatalf("flag-accepted effect should run: %v", err)
	}
	if !ran {
		t.Error("the scanner did not run")
	}
}

// A dynamic scanner exists to send traffic. Gating the thing the control is *for* would train
// people to accept without reading, so network is declared and recorded, not gated.
func TestNetworkEffectIsDeclaredNotGated(t *testing.T) {
	var ran bool
	s := effectScanner{
		name: "probes", ran: &ran,
		effects: []plugin.Effect{{Kind: plugin.EffectNetwork, Detail: "sends probe traffic"}},
	}
	res, err := effectEngine(t, s).Run(context.Background(), effectModel())
	if err != nil {
		t.Fatalf("a network effect should not block a run: %v", err)
	}
	if !ran {
		t.Error("the scanner did not run")
	}
	if len(res.Effects) != 1 || res.Effects[0].Kind != plugin.EffectNetwork {
		t.Errorf("the run should record what it did: %+v", res.Effects)
	}
}

// A scanner that only reads an artifact says nothing, which keeps the disclosure worth reading.
func TestReadOnlyScannerRecordsNoEffects(t *testing.T) {
	res, err := effectEngine(t, effectScanner{name: "reads"}).Run(context.Background(), effectModel())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Effects) != 0 {
		t.Errorf("want no effects recorded, got %+v", res.Effects)
	}
}

// optionController plans one job per component image, setting the option "opt" on the jobs of
// the components named in on.
type optionController struct {
	scanner string
	on      map[string]bool
}

func (c optionController) Info() plugin.ControllerInfo {
	return plugin.ControllerInfo{Name: "images", Scope: plugin.ScopeComponent, DefaultScanners: []string{c.scanner}}
}

func (c optionController) Plan(_ saga.Model, comp *saga.Component) ([]plugin.ScanJob, error) {
	if comp == nil {
		return nil, nil
	}
	var jobs []plugin.ScanJob
	for _, img := range comp.Images {
		jobs = append(jobs, plugin.ScanJob{Scanner: c.scanner, Target: plugin.ImageTarget{Ref: img.Image},
			Config: plugin.Config{"opt": c.on[comp.Name]}})
	}
	return jobs, nil
}

func (c optionController) Aggregate(reports []sarif.Report) (plugin.ControlResult, error) {
	return plugin.ControlResult{Control: "images", Report: sarif.Merge(reports...)}, nil
}

// twoComponentModel is two components, each with an image of its own.
func twoComponentModel() saga.Model {
	return saga.Model{
		Config: saga.Config{Controls: map[string]saga.ControllerSettings{"images": {"enabled": true}}},
		Components: []saga.Component{
			{Name: "api", Images: []saga.Image{{Image: "acme/api:1"}}},
			{Name: "web", Images: []saga.Image{{Image: "acme/web:1"}}},
		},
	}
}

// An effect an option turns on belongs to the jobs whose config sets it: recorded when one of two
// components sets it, and not when neither does.
func TestOptionEffectIsRecordedOnlyForTheJobsThatSetIt(t *testing.T) {
	s := effectScanner{name: "resolves", effects: []plugin.Effect{{
		Kind: plugin.EffectDisclosure, Detail: "sends coordinates", Option: "opt",
	}}}
	for name, tc := range map[string]struct {
		on   map[string]bool
		want int
	}{
		"one of two sets it": {map[string]bool{"api": true}, 1},
		"neither sets it":    {nil, 0},
	} {
		reg := NewRegistry()
		reg.RegisterController(optionController{scanner: s.name, on: tc.on})
		reg.RegisterScanner(s)
		res, err := New(reg).Run(context.Background(), twoComponentModel())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(res.Effects) != tc.want {
			t.Errorf("%s: effects = %+v, want %d", name, res.Effects, tc.want)
		}
	}
}

// A consent-gated effect behind an option refuses only the job that sets it.
func TestOptionEffectIsGatedOnlyWhereSet(t *testing.T) {
	s := effectScanner{name: "creates", effects: []plugin.Effect{{
		Kind: plugin.EffectMutate, Detail: "creates a Job", Option: "opt",
	}}}
	run := func(on map[string]bool) error {
		reg := NewRegistry()
		reg.RegisterController(optionController{scanner: s.name, on: on})
		reg.RegisterScanner(s)
		_, err := New(reg).Run(context.Background(), twoComponentModel())
		return err
	}
	if err := run(nil); err != nil {
		t.Errorf("no job sets the option, so nothing needs accepting: %v", err)
	}
	if err := run(map[string]bool{"web": true}); err == nil || !strings.Contains(err.Error(), "creates a Job") {
		t.Errorf("the job setting the option should be refused, got %v", err)
	}
}

func TestDedupeEffects(t *testing.T) {
	net := plugin.Effect{Kind: plugin.EffectNetwork, Detail: "probes"}
	mut := plugin.Effect{Kind: plugin.EffectMutate, Detail: "creates"}
	got := dedupeEffects([]plugin.Effect{net, mut, net, mut})
	if len(got) != 2 {
		t.Fatalf("want 2 distinct effects, got %+v", got)
	}
	// Stable order, so two runs of the same scan produce the same report.
	if got[0].Kind != plugin.EffectMutate || got[1].Kind != plugin.EffectNetwork {
		t.Errorf("effects should be ordered deterministically, got %+v", got)
	}
	if dedupeEffects(nil) != nil {
		t.Error("no effects should stay nil")
	}
}

func TestEffectKindRequiresConsent(t *testing.T) {
	for kind, want := range map[plugin.EffectKind]bool{
		plugin.EffectMutate:    true,
		plugin.EffectPrivilege: true,
		plugin.EffectNetwork:   false,
	} {
		if got := kind.RequiresConsent(); got != want {
			t.Errorf("%s.RequiresConsent() = %v, want %v", kind, got, want)
		}
	}
}

// specController plans one host job per component, with spec on the hosts of the components named
// in spec.
type specController struct {
	scanner string
	spec    map[string]bool
}

func (c specController) Info() plugin.ControllerInfo {
	return plugin.ControllerInfo{Name: "images", Scope: plugin.ScopeComponent, DefaultScanners: []string{c.scanner}}
}

func (c specController) Plan(_ saga.Model, comp *saga.Component) ([]plugin.ScanJob, error) {
	if comp == nil {
		return nil, nil
	}
	host := plugin.HostTarget{URL: "https://" + comp.Name + ".example.com"}
	if c.spec[comp.Name] {
		host.Spec = &plugin.HostSpec{Path: "./" + comp.Name + ".yaml"}
	}
	return []plugin.ScanJob{{Scanner: c.scanner, Target: host}}, nil
}

func (c specController) Aggregate(reports []sarif.Report) (plugin.ControlResult, error) {
	return plugin.ControlResult{Control: "images", Report: sarif.Merge(reports...)}, nil
}

// A consent-gated effect that a host's spec turns on refuses the job whose host declares spec and
// no other. Accepted, it runs, and it is recorded for that job alone.
func TestSpecEffectIsGatedOnlyForAHostWithSpec(t *testing.T) {
	s := effectScanner{name: "fuzzes", effects: []plugin.Effect{
		{Kind: plugin.EffectNetwork, Detail: "probes"},
		{Kind: plugin.EffectMutate, Detail: "fuzzes every parameter", Spec: true},
	}}
	run := func(spec map[string]bool, allow ...string) (Result, error) {
		reg := NewRegistry()
		reg.RegisterController(specController{scanner: s.name, spec: spec})
		reg.RegisterScanner(s)
		model := twoComponentModel()
		model.Config.AllowEffects = saga.EffectPermissions(allow)
		return New(reg).Run(context.Background(), model)
	}
	if _, err := run(nil); err != nil {
		t.Errorf("no host declares spec, so nothing needs accepting: %v", err)
	}
	if _, err := run(map[string]bool{"web": true}); err == nil || !strings.Contains(err.Error(), "fuzzes every parameter") ||
		strings.Contains(err.Error(), "images/api/") {
		t.Errorf("only the host with spec should be refused, naming what it would do, got %v", err)
	}
	res, err := run(map[string]bool{"web": true}, "mutate")
	if err != nil {
		t.Fatalf("mutate accepted: %v", err)
	}
	mutates := 0
	for _, e := range res.Effects {
		if e.Kind == plugin.EffectMutate {
			mutates++
		}
	}
	if mutates != 1 {
		t.Errorf("effects = %+v, want mutate recorded once, for the host with spec", res.Effects)
	}
}

// A component with two targets plans a job for each, and an unaccepted effect is refused the same
// way for both, so the refusal is reported once: one thing to fix, said once.
func TestAnUnacceptedEffectIsRefusedOnceForEveryJobItStops(t *testing.T) {
	var ran bool
	s := effectScanner{
		name: "creates-things", ran: &ran,
		effects: []plugin.Effect{{Kind: plugin.EffectMutate, Detail: "creates a Job in the cluster"}},
	}
	m := effectModel()
	m.Components[0].Images = append(m.Components[0].Images, saga.Image{Image: "alpine:4"})
	_, err := effectEngine(t, s).Run(context.Background(), m)
	if err == nil {
		t.Fatal("expected the run to refuse a scanner with an unaccepted effect")
	}
	if n := strings.Count(err.Error(), "creates a Job in the cluster"); n != 1 {
		t.Errorf("the refusal is reported %d times, want once:\n%v", n, err)
	}
	if ran {
		t.Error("the scanner ran despite its effect not being accepted")
	}
}
