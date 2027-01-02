package controllers

import (
	"reflect"
	"testing"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
)

// Turning the scanners back on is asked of a copy: the descriptor a scan runs keeps what it says.
func TestWithDefaultsOnLeavesTheDescriptorAlone(t *testing.T) {
	info := plugin.ControllerInfo{Name: "sca", DefaultScanners: []string{"trivy-fs"}}
	build := func() (saga.Model, *saga.Component) {
		blk := func() map[string]saga.ControllerSettings {
			return map[string]saga.ControllerSettings{"sca": {"trivyFs": map[string]any{"enabled": false, "pkgTypes": "os"}}}
		}
		return saga.Model{Config: saga.Config{Controls: blk()}}, &saga.Component{Name: "app", Controls: blk()}
	}
	model, comp := build()
	gotModel, gotComp, off := WithDefaultsOn(model, comp, info)
	if !reflect.DeepEqual(off, []string{"trivy-fs"}) {
		t.Errorf("off = %q", off)
	}
	want := []scannerSelection{{Name: "trivy-fs", Config: plugin.Config{"pkgTypes": "os"}}}
	if got := resolveScanners(gotModel, gotComp, "sca", info.DefaultScanners); !reflect.DeepEqual(got, want) {
		t.Errorf("resolved %+v, want the scanner on with its options", got)
	}
	if m, c := build(); !reflect.DeepEqual(model, m) || !reflect.DeepEqual(comp, c) {
		t.Error("the descriptor was changed")
	}
	if _, c, off := WithDefaultsOn(model, nil, info); c != nil || off != nil {
		t.Errorf("without a component: %v, %q", c, off)
	}
}

func TestScannersOffWarning(t *testing.T) {
	for _, tc := range []struct {
		scanners, what []string
		required       string
		want           string
	}{
		{[]string{"trivy-fs"}, nil, "", "sca is on for app and checks nothing, because sca.trivyFs is off. Turn a scanner on, or set `sca: {enabled: false}`."},
		{[]string{"trivy-fs"}, []string{"a", "b"}, "", "sca does not check a and b in app, because sca.trivyFs is off."},
		{[]string{"trivy-fs", "grype-fs"}, []string{"a", "b", "c", "d", "e"}, "", "sca does not check a, b, c and 2 more in app, because sca.trivyFs and sca.grypeFs are off."},
		{[]string{"trivy-fs"}, []string{"a"}, "the policy needs it", "sca fails for a in app: sca.trivyFs is off and the policy needs it."},
	} {
		if got := ScannersOffWarning("sca", "app", tc.scanners, tc.what, tc.required); got != tc.want {
			t.Errorf("got  %q\nwant %q", got, tc.want)
		}
	}
}

// Only an image no signer covers is one `unmatched: fail` is about.
func TestProvenanceRequiresACheckOnlyForAnUncoveredImage(t *testing.T) {
	signers := []any{map[string]any{"name": "acme", "images": []any{"r/signed*"}, "x509": map[string]any{"trustStore": "r.pem", "subject": "CN=a"}}}
	model := func(unmatched string, signers any) saga.Model {
		return saga.Model{Config: saga.Config{Controls: map[string]saga.ControllerSettings{"provenance": {"unmatched": unmatched, "signers": signers}}}}
	}
	comp := &saga.Component{Name: "app", Images: []saga.Image{{Image: "r/signed:1"}, {Image: "r/other:1"}}}
	for _, tc := range []struct {
		name   string
		model  saga.Model
		target plugin.Target
		want   bool
	}{
		{"uncovered", model("fail", signers), plugin.ImageTarget{Ref: "r/other:1"}, true},
		{"covered", model("fail", signers), plugin.ImageTarget{Ref: "r/signed:1"}, false},
		{"observed", model("observe", signers), plugin.ImageTarget{Ref: "r/other:1"}, false},
		{"not an image", model("fail", signers), plugin.RepositoryTarget{URL: "r/other:1"}, false},
		{"not declared", model("fail", signers), plugin.ImageTarget{Ref: "r/else:1"}, false},
		{"signers that do not parse", model("fail", []any{map[string]any{"name": "x"}}), plugin.ImageTarget{Ref: "r/other:1"}, false},
	} {
		if got := (Provenance{}).RequiresCheck(tc.model, comp, tc.target) != ""; got != tc.want {
			t.Errorf("%s: required = %v, want %v", tc.name, got, tc.want)
		}
	}
}
