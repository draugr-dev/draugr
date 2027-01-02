package engine_test

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/builtins"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/saga"
)

type settings = saga.ControllerSettings

var (
	on       = settings{"enabled": true}
	scaOff   = settings{"enabled": true, "trivyFs": settings{"enabled": false}}
	twoRepos = []saga.Repository{{URL: "https://example.test/a.git"}, {URL: "https://example.test/b.git"}}
)

func project(controls map[string]settings, comps ...saga.Component) saga.Model {
	return saga.Model{Config: saga.Config{Controls: controls}, Components: comps}
}

func lines(m saga.Model, opts ...engine.Option) []string {
	return engine.UnservedLines(engine.New(builtins.Registry(), opts...).Unserved(m))
}

// A control that is on with no scanner to run is named for each component it checks nothing in, and
// one that another scanner or an import serves is not.
func TestAControlWithNoScannerOnIsNamed(t *testing.T) {
	t.Parallel()
	app := saga.Component{Name: "app", Repositories: twoRepos}
	with := func(c saga.Component, control string, s settings) saga.Component {
		c.Controls = map[string]settings{control: s}
		return c
	}
	imported := app
	imported.Imports = []saga.Import{{Control: "sca", File: "other.sarif"}}
	elsewhere := app
	elsewhere.Imports = []saga.Import{{Control: "sast", File: "other.sarif"}}
	web := saga.Component{Name: "web", Hosts: []saga.Host{{URL: "https://example.test"}}}
	reach := project(map[string]settings{"sca": scaOff}, app)
	reach.Config.Reachability = &saga.ReachabilityConfig{Analyzers: []string{"govulncheck"}}
	named := []string{"app: sca: no scanner on · trivy-fs off"}

	for _, tc := range []struct {
		name string
		m    saga.Model
		opts []engine.Option
		want []string
	}{
		{"off for the project", project(map[string]settings{"sca": scaOff}, app), nil, named},
		{"off in the component", project(map[string]settings{"sca": on}, with(app, "sca", settings{"trivyFs": settings{"enabled": false}})), nil, named},
		{"turned back on in the component", project(map[string]settings{"sca": scaOff}, with(app, "sca", settings{"trivyFs": settings{"enabled": true}})), nil, nil},
		{"every scanner left on", project(map[string]settings{"sca": on}, app), nil, nil},
		{"the control is off", project(map[string]settings{"sca": {"enabled": false, "trivyFs": settings{"enabled": false}}}, app), nil, nil},
		{"another scanner is on", project(map[string]settings{"sca": {"enabled": true, "trivyFs": settings{"enabled": false}, "grypeFs": settings{"enabled": true}}}, app), nil, nil},
		{"only an analyzer, which finds nothing", reach, nil, named},
		{"an import serves it", project(map[string]settings{"sca": scaOff}, imported), nil, nil},
		{"an import serves another control", project(map[string]settings{"sca": scaOff}, elsewhere), nil, named},
		{"the component declares nothing it checks", project(map[string]settings{"sca": scaOff}, web), nil, nil},
		{"a host control", project(map[string]settings{"headers": {"enabled": true, "draugrHeaders": settings{"enabled": false}}}, web), nil,
			[]string{"web: headers: no scanner on · draugr-headers off"}},
		{"out of scope by control", project(map[string]settings{"sca": scaOff}, app), []engine.Option{engine.WithScope(engine.Scope{Controls: []string{"sast"}})}, nil},
		{"out of scope by component", project(map[string]settings{"sca": scaOff}, app, web), []engine.Option{engine.WithScope(engine.Scope{Components: []string{"web"}})}, nil},
		{"turned off by the caller, which reports it", project(map[string]settings{"sca": scaOff}, app), []engine.Option{engine.WithScannersOff([]string{"trivy-fs"})}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := lines(tc.m, tc.opts...); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// images is two images an x509 signer covers and one none does, so each verifier has work.
func images(extra settings) saga.Model {
	prov := settings{"enabled": true, "signers": []any{settings{
		"name": "acme", "images": []any{"*/signed*"},
		"x509": settings{"trustStore": "root.pem", "subject": "C=US, ST=WA, O=Acme, CN=release"},
	}}}
	for k, v := range extra {
		prov[k] = v
	}
	return project(map[string]settings{"provenance": prov}, saga.Component{Name: "app", Images: []saga.Image{
		{Image: "r.test/signed-a:1"}, {Image: "r.test/signed-b:1"}, {Image: "r.test/other:1"}}})
}

// Where a control picks a scanner per target, the targets whose scanner is off are named, and not the
// control, which still checks the rest.
func TestAnImageWhoseVerifierIsOffIsNamed(t *testing.T) {
	t.Parallel()
	cosign, notation := settings{"cosign": settings{"enabled": false}}, settings{"notation": settings{"enabled": false}}
	for name, tc := range map[string]struct {
		extra settings
		want  []string
	}{
		"both on":      {nil, nil},
		"cosign off":   {cosign, []string{"app: r.test/other:1: provenance skips it · cosign off"}},
		"notation off": {notation, []string{"app: r.test/signed-a:1: provenance skips it · notation off", "app: r.test/signed-b:1: provenance skips it · notation off"}},
		"both off": {settings{"cosign": cosign["cosign"], "notation": notation["notation"]},
			[]string{"app: provenance: no scanner on · notation, cosign off"}},
	} {
		if got := lines(images(tc.extra)); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

// A descriptor the control refuses is Plan's to report.
func TestUnservedLeavesARefusedDescriptorToPlan(t *testing.T) {
	t.Parallel()
	m := images(settings{"cosign": settings{"enabled": false}})
	m.Components[0].Images[2].SignedBy = "nobody"
	if got := lines(m); got != nil {
		t.Errorf("got %q, want nothing", got)
	}
}

// A run that plans nothing because the scanners are off says so, rather than blaming the surface.
func TestARunWithItsScannersOffNamesThem(t *testing.T) {
	t.Parallel()
	m := project(map[string]settings{"sca": scaOff, "sast": {"enabled": true, "semgrep": settings{"enabled": false}}},
		saga.Component{Name: "app", Repositories: twoRepos}, saga.Component{Name: "b", Repositories: twoRepos})
	res, _ := engine.New(builtins.Registry()).Run(context.Background(), m)
	got := strings.Join(res.ScanErrors["(planning)"], "\n")
	if want := "every scanner they would use is off: sast (semgrep) and sca (trivy-fs)"; !strings.Contains(got, want) {
		t.Errorf("got %q, want it to say %q", got, want)
	}
	if len(res.Unserved) != 4 {
		t.Errorf("Unserved = %+v, want both controls in both components", res.Unserved)
	}
}

// `unmatched: fail` asks for a signer on every image, so the one no signer covers fails the control
// while cosign is off. An image a signer covers does not.
func TestUnmatchedFailDoesNotPassWithCosignOff(t *testing.T) {
	t.Parallel()
	off := settings{"cosign": settings{"enabled": false}, "notation": settings{"enabled": false}, "unmatched": "fail"}
	res, err := engine.New(builtins.Registry()).Run(context.Background(), images(off))
	got := strings.Join(res.ScanErrors["provenance"], "\n")
	if want := "r.test/other:1 not checked: cosign is off and no signer covers this image, which provenance.unmatched: fail does not allow. Turn provenance.cosign on, or declare a signer for the image"; got != want {
		t.Errorf("ScanErrors = %q, want %q", got, want)
	}
	if err == nil || !strings.Contains(err.Error(), "r.test/other:1") {
		t.Errorf("err = %v, want it to name the image", err)
	}
	// Accepting a control's error is for a scanner that failed. No scanner ran here, so the run also
	// carries the error that cannot be accepted.
	planning := strings.Join(res.ScanErrors["(planning)"], "\n")
	if want := "every scanner they would use is off: provenance (notation, cosign)"; !strings.Contains(planning, want) {
		t.Errorf("planning errors = %q, want %q", planning, want)
	}
	// Each verifier's images are named with the verifier that is off for them.
	want := []string{
		"app: r.test/signed-a:1: provenance skips it · notation off",
		"app: r.test/signed-b:1: provenance skips it · notation off",
		"app: r.test/other:1: provenance skips it · cosign off",
	}
	if got := engine.UnservedLines(res.Unserved); !reflect.DeepEqual(got, want) {
		t.Errorf("unserved = %q, want %q", got, want)
	}

}
