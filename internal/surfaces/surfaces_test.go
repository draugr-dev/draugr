package surfaces

import (
	"slices"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/saga"
)

func TestUncoveredSurfacesNamesWhatNobodyChecks(t *testing.T) {
	// A descriptor declaring a host with the host controls off scans everything about that
	// component except the thing it exposes to the internet, and says nothing.
	model := &saga.Model{
		Config: saga.Config{Controls: map[string]saga.ControllerSettings{
			"sca": {"enabled": true},
		}},
		Components: []saga.Component{
			{Name: "web", Repositories: []saga.Repository{{URL: "u"}}, Hosts: []saga.Host{{URL: "h"}}},
			{Name: "svc", Images: []saga.Image{{Image: "i"}}},
		},
	}
	got := Uncovered(model)
	want := []string{
		"web declares the hosts surface, and the dast, headers and tls controls are not enabled",
		"svc declares the images surface, and the images control is not enabled",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestUncoveredSurfacesTreatsPartialCoverAsCovered(t *testing.T) {
	// One enabled control means somebody is looking. Nagging about the rest would make the note
	// routine, and a routine note is one nobody reads.
	model := &saga.Model{
		Config: saga.Config{Controls: map[string]saga.ControllerSettings{
			"headers": {"enabled": true},
		}},
		Components: []saga.Component{{Name: "web", Hosts: []saga.Host{{URL: "h"}}}},
	}
	if got := Uncovered(model); len(got) != 0 {
		t.Errorf("partial cover is cover: %q", got)
	}
}

func TestUncoveredSurfacesRespectsAPerComponentOverride(t *testing.T) {
	// A control enabled on the component alone still counts as looking.
	model := &saga.Model{
		Components: []saga.Component{{
			Name:     "svc",
			Images:   []saga.Image{{Image: "i"}},
			Controls: map[string]saga.ControllerSettings{"images": {"enabled": true}},
		}},
	}
	if got := Uncovered(model); len(got) != 0 {
		t.Errorf("a per-component enable is still enabled: %q", got)
	}
}

func TestUncoveredSurfacesIsSilentWhenEverythingIsCovered(t *testing.T) {
	model := &saga.Model{
		Config:     saga.Config{Controls: map[string]saga.ControllerSettings{"sca": {"enabled": true}}},
		Components: []saga.Component{{Name: "web", Repositories: []saga.Repository{{URL: "u"}}}},
	}
	if got := Uncovered(model); len(got) != 0 {
		t.Errorf("nothing to say: %q", got)
	}
}

// A host is examined by three controls, and one of them is never suggested. Coverage has to count
// all three, or a host with the passive controls off is reported as missing two when nothing at
// all is looking at it.
func TestAHostGapCountsTheControlNobodyIsOffered(t *testing.T) {
	withHost := &saga.Model{Components: []saga.Component{{Name: "web", Hosts: []saga.Host{{URL: "h"}}}}}
	gaps := Gaps(withHost)
	if len(gaps) != 1 {
		t.Fatalf("got %d gaps, want the host: %+v", len(gaps), gaps)
	}
	if got := strings.Join(gaps[0].Controls, ","); got != "dast,headers,tls" {
		t.Errorf("controls = %q, want every control that looks at a host", got)
	}
}

// And the one nobody is offered does not keep a covered host in the list forever: a descriptor
// that enabled the passive controls has somebody looking, which is what the gap is about.
func TestAHostIsCoveredWithoutTheControlNobodyIsOffered(t *testing.T) {
	covered := &saga.Model{
		Config: saga.Config{Controls: map[string]saga.ControllerSettings{
			"headers": {"enabled": true}, "tls": {"enabled": true},
		}},
		Components: []saga.Component{{Name: "web", Hosts: []saga.Host{{URL: "h"}}}},
	}
	if gaps := Gaps(covered); len(gaps) != 0 {
		t.Errorf("a host two controls are reading is not unexamined: %+v", gaps)
	}
}

// dast on covers nothing headers and tls look at, so a host with both off is still a gap, and names
// only the two that are off. One of headers or tls on covers it.
func TestDastDoesNotCoverAHost(t *testing.T) {
	model := func(on ...string) *saga.Model {
		controls := map[string]saga.ControllerSettings{}
		for _, name := range on {
			controls[name] = saga.ControllerSettings{"enabled": true}
		}
		return &saga.Model{Config: saga.Config{Controls: controls},
			Components: []saga.Component{{Name: "web", Hosts: []saga.Host{{URL: "h"}}}, {Name: "api", Hosts: []saga.Host{{URL: "a"}}}}}
	}
	gaps := Gaps(model("dast"))
	if len(gaps) != 2 {
		t.Fatalf("got %d gaps, want both hosts with dast alone on: %+v", len(gaps), gaps)
	}
	for _, g := range gaps {
		if got := strings.Join(g.Controls, ","); got != "headers,tls" {
			t.Errorf("%s: controls = %q, want headers,tls", g.Component, got)
		}
	}
	for _, on := range [][]string{{"dast", "headers"}, {"tls"}} {
		if gaps := Gaps(model(on...)); len(gaps) != 0 {
			t.Errorf("%v on: gaps %+v, want none", on, gaps)
		}
	}
}

func TestComponentHasRejectsASurfaceThatDoesNotExist(t *testing.T) {
	// Controls is the only source of surface names; an unknown one must not read as declared,
	// because a "yes" here would put a component into the uncovered list for a surface it has no
	// way to cover.
	c := &saga.Component{Name: "svc", Images: []saga.Image{{Image: "i"}}}
	if ComponentHas(c, "endpoints") {
		t.Error("an unknown surface is not declared")
	}
}

// Discovery's promise is that the descriptor writes itself. One that enables no control has not
// written itself. It has written a shape, and its first scan reports PASS having checked
// nothing.
func TestEnableControlsForSurface(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		comp saga.Component
		want []string
	}{
		{"repositories", saga.Component{Repositories: []saga.Repository{{URL: "u"}}}, []string{"iac", "sast", "sca", "secrets"}},
		{"images", saga.Component{Images: []saga.Image{{Image: "nginx:1"}}}, []string{"images"}},
		{"kubernetes", saga.Component{Kubernetes: []saga.ClusterRef{{}}}, []string{"kubernetes"}},

		// Passive host controls only. dast sends attack traffic at a live service, and enabling
		// that because a survey noticed the service exists is not discovery's decision to make.
		{"hosts", saga.Component{Hosts: []saga.Host{{URL: "https://x.test"}}}, []string{"headers", "tls"}},

		{"nothing discovered", saga.Component{Name: "empty"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := &saga.Model{Components: []saga.Component{tc.comp}}
			got := EnableControls(m, m.Components)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("enabled %v, want %v", got, tc.want)
			}
			for _, name := range tc.want {
				if m.Config.Controls[name] == nil {
					t.Errorf("%s should be present in the descriptor", name)
				}
			}
			if tc.name == "hosts" && m.Config.Controls["dast"] != nil {
				t.Error("dast must not be enabled by discovery")
			}
		})
	}
}

// --merge runs against a descriptor people edit. A survey that re-enabled something switched off
// by hand would be a worse failure than the one this fixes.
func TestEnableControlsLeavesConfiguredControlsAlone(t *testing.T) {
	t.Parallel()

	m := &saga.Model{
		Config: saga.Config{Controls: map[string]saga.ControllerSettings{
			"sca":     {"enabled": false},
			"secrets": {"enabled": true, "someOption": "kept"},
		}},
		Components: []saga.Component{{Repositories: []saga.Repository{{URL: "u"}}}},
	}
	added := EnableControls(m, m.Components)

	if slices.Contains(added, "sca") || slices.Contains(added, "secrets") {
		t.Errorf("a configured control must be left alone, added %v", added)
	}
	if enabled, _ := m.Config.Controls["sca"]["enabled"].(bool); enabled {
		t.Error("a control switched off by hand must stay off")
	}
	if m.Config.Controls["secrets"]["someOption"] != "kept" {
		t.Error("an existing control's options must survive")
	}
	// The ones nobody mentioned are still filled in.
	if !slices.Equal(added, []string{"iac", "sast"}) {
		t.Errorf("added = %v, want [iac sast]", added)
	}
}

// A control off beside another that examines the same surface is named, grouped by control across
// components, and a surface nothing examines is left to Gaps.
func TestOffControls(t *testing.T) {
	model := &saga.Model{
		Config: saga.Config{Controls: map[string]saga.ControllerSettings{
			"headers": {"enabled": true}, "sca": {"enabled": true},
		}},
		Components: []saga.Component{
			{Name: "api", Hosts: []saga.Host{{URL: "a"}}, Repositories: []saga.Repository{{URL: "r"}}},
			{Name: "web", Hosts: []saga.Host{{URL: "w"}},
				Controls: map[string]saga.ControllerSettings{"tls": {"enabled": true}}},
			{Name: "edge", Hosts: []saga.Host{{URL: "e"}},
				Controls: map[string]saga.ControllerSettings{"headers": {"enabled": false}}},
		},
	}
	var got []string
	for _, o := range OffControls(model) {
		got = append(got, o.Control+"/"+o.Surface+":"+strings.Join(o.Components, ","))
	}
	want := []string{"dast/hosts:api,web", "tls/hosts:api", "iac/repositories:api", "sast/repositories:api", "secrets/repositories:api"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	// edge has headers off and no tls, so its host is a gap and has no row here.
	if gaps := Gaps(model); len(gaps) != 1 || gaps[0].Component != "edge" {
		t.Errorf("gaps %+v, want edge's host", gaps)
	}
}
