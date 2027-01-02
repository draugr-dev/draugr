package saga

import (
	"strings"
	"testing"
)

// added merges frag into the descriptor data holds, as a survey does, and returns the file after.
func added(t *testing.T, data string, frag Fragment) string {
	t.Helper()
	m, err := loadModel([]byte(data), false)
	if err != nil {
		t.Fatal(err)
	}
	return writeMerge(t, data, m, frag)
}

func writeMerge(t *testing.T, data string, m *Model, frag Fragment) string {
	t.Helper()
	before, err := Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	Merge(m, frag)
	after, err := Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if after, err = AnnotateExposures(after, frag.ExposureReasons); err != nil {
		t.Fatal(err)
	}
	out, err := WriteAdditions([]byte(data), before, after)
	if err != nil {
		t.Fatal(err)
	}
	// Whatever the file looks like, it has to read back as what the merge made.
	got, err := loadModel(out, false)
	if err != nil {
		t.Fatalf("the written file does not load: %v\n%s", err, out)
	}
	if len(m.Fragments) == 0 {
		want, _ := Marshal(m)
		have, _ := Marshal(got)
		if string(want) != string(have) {
			t.Errorf("the file says:\n%s\nthe merge made:\n%s", have, want)
		}
	}
	return string(out)
}

const handWritten = `# Owned by the payments team.
project: shop

config:
  controls:
    secrets: { enabled: true }   # always

components:
  # The public shop.
  - name: shop
    exposure: authenticated # decided in review
    images:
      - image: reg.example/shop:1   # pinned by ops
      # - image: reg.example/old:1
    hosts: [{ name: www, url: "https://shop.example" }]

  - name: batch
    repositories:
    - url: https://git.example/batch.git
      ignore:
      - "**/*.md"
`

// An addition changes the lines it adds and no other: comments, blank lines, a commented-out entry,
// flow style and alignment are all the author's.
func TestAnAdditionLeavesEveryOtherLineAlone(t *testing.T) {
	got := added(t, handWritten, Fragment{
		Components: []Component{
			{Name: "shop", Images: []Image{{Image: "reg.example/shop:1"}, {Image: "reg.example/cart:2", Digest: "sha256:aa"}}},
			{Name: "batch", Exposure: "internal", Repositories: []Repository{{URL: "https://git.example/jobs.git", Revision: "main"}}},
			{Name: "new", Exposure: "public", Images: []Image{{Image: "reg.example/new:1"}}},
		},
		Clusters:        map[string]Cluster{"prod": {Context: "prod"}},
		ExposureReasons: map[string]string{"batch": "no Ingress found", "new": "an Ingress routes into it"},
	})
	want := handWritten
	for _, e := range [][2]string{
		{"      - image: reg.example/shop:1   # pinned by ops\n",
			"      - image: reg.example/cart:2\n        digest: sha256:aa\n"},
		{"  - name: batch\n", "    exposure: internal # no Ingress found\n"},
		{"      - \"**/*.md\"\n", "    - url: https://git.example/jobs.git\n      revision: main\n" +
			"  - name: new\n    exposure: public # an Ingress routes into it\n    images:\n      - image: reg.example/new:1\n" +
			"clusters:\n  prod:\n    context: prod\n"},
	} {
		want = strings.Replace(want, e[0], e[0]+e[1], 1)
	}
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

// Nothing new leaves the file byte for byte as it was, CRLF endings and a missing last newline included.
func TestNothingAddedChangesNothing(t *testing.T) {
	for _, data := range []string{handWritten, strings.ReplaceAll(handWritten, "\n", "\r\n"), strings.TrimRight(handWritten, "\n")} {
		if got := added(t, data, Fragment{Components: []Component{{Name: "shop", Images: []Image{{Image: "reg.example/shop:1"}}}}}); got != data {
			t.Errorf("the file changed:\n%s", got)
		}
	}
}

// What an included fragment says stays in the fragment. Its component gets an entry here for what the
// survey added and nothing else, so its owner can still raise its exposure.
func TestAnAdditionCopiesNothingFromAFragment(t *testing.T) {
	const data = "project: inc\nfragments:\n  - path: team.saga-fragment.yaml\n"
	m, err := loadModel([]byte(data), false)
	if err != nil {
		t.Fatal(err)
	}
	Merge(m, Fragment{
		Clusters: map[string]Cluster{"prod": {Context: "prod"}},
		Components: []Component{
			{Name: "app", Exposure: "internal", Criticality: "supporting", Repositories: []Repository{{URL: "/work/app"}},
				Images: []Image{{Image: "reg.example/app:1"}}, Kubernetes: []ClusterRef{{Cluster: "prod", Namespaces: []string{"a"}}}},
			{Name: "other", Exposure: "public"},
		}})
	got := writeMerge(t, data, m, Fragment{Components: []Component{
		{Name: "app", Exposure: "public", Images: []Image{{Image: "reg.example/app:1", Digest: "sha256:aa"}, {Image: "reg.example/side:1"}},
			Kubernetes: []ClusterRef{{Cluster: "prod"}}},
		{Name: "other", Exposure: "internal"},
	}})
	// The cluster is listed with no namespaces, which is what widens the fragment's entry to all of it.
	want := data + "components:\n  - name: app\n    images:\n      - image: reg.example/app:1\n        digest: sha256:aa\n" +
		"      - image: reg.example/side:1\n    kubernetes:\n      - cluster: prod\n"
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

// Shapes with no line to add to, and text that runs over lines. Each has to read back as the merge
// made it, which writeMerge checks, and keep its comments.
func TestAnAdditionReadsBackWhateverTheLayout(t *testing.T) {
	t.Setenv("IMAGE_TAG", "7")
	survey := Fragment{Components: []Component{
		{Name: "shop", Exposure: "public", Images: []Image{{Image: "reg.example/shop:7", Digest: "sha256:bb"}, {Image: "reg.example/cart:2"}}},
		{Name: "new", Hosts: []Host{{Name: "n", URL: "https://n.example"}}},
	}}
	for name, tc := range map[string]struct{ data, keeps string }{
		"flow list":         {"project: a\ncomponents:\n  - name: shop # kept\n    images: [{image: \"reg.example/shop:7\"}]\n", "# kept"},
		"flow component":    {"project: a\ncomponents:\n  - {name: shop} # kept\n", "# kept"},
		"flow components":   {"project: a # kept\ncomponents: [{name: shop}]\n", "# kept"},
		"empty list":        {"project: a # kept\ncomponents: []\n", "# kept\ncomponents:\n  - name: shop\n    exposure: public\n"},
		"no components":     {"project: a # kept\n", "# kept"},
		"old digest":        {"project: a\ncomponents:\n  - name: shop\n    images:\n      - image: reg.example/shop:7\n        digest: \"sha256:aa\" # kept\n", "# kept"},
		"a variable":        {"project: a\ncomponents:\n  - name: shop\n    images:\n      - image: reg.example/shop:${{ IMAGE_TAG }} # kept\n", "shop:${{ IMAGE_TAG }} # kept"},
		"older spelling":    {"project: a\nconfig:\n  controllers:\n    sca: { enabled: true } # kept\n", "# kept"},
		"block text":        {"project: a\ncomponents:\n  - name: shop\n    labels:\n      note: |\n        one\n\n        two\n# kept\n", "two"},
		"quoted over lines": {"project: a\ncomponents:\n  - name: shop\n    labels:\n      note: \"one\n        two\"\n# kept\n", "# kept"},
		"alias":             {"project: a # kept\ncomponents:\n  - name: one\n    images: &i\n      - image: reg.example/x:1\n  - name: shop\n    images: *i\n", "# kept"},
		"no last newline":   {"project: a # kept\ncomponents:\n  - name: shop", "# kept"},
		"windows endings":   {"project: a # kept\r\ncomponents:\r\n  - name: shop\r\n", "# kept\r\n"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := added(t, tc.data, survey); !strings.Contains(got, tc.keeps) {
				t.Errorf("lost %q:\n%s", tc.keeps, got)
			}
		})
	}
}

// A survey of a whole cluster widens an entry naming namespaces, which takes the key out.
func TestAnAdditionCanWidenACluster(t *testing.T) {
	got := added(t, "project: a # kept\nclusters:\n  p:\n    context: p\ncomponents:\n  - name: p\n    kubernetes:\n      - cluster: p\n        namespaces: [x]\n",
		Fragment{Components: []Component{{Name: "p", Kubernetes: []ClusterRef{{Cluster: "p"}}}}})
	if strings.Contains(got, "namespaces") || !strings.Contains(got, "# kept") {
		t.Errorf("got:\n%s", got)
	}
}

// A control's settings are added to where the others are, and a list in them is added to as well.
func TestAnAdditionWritesControlSettings(t *testing.T) {
	signer := func(name string) map[string]ControllerSettings {
		return map[string]ControllerSettings{"provenance": {"signers": []any{map[string]any{"name": name, "images": []any{"reg.example/*"}}}}}
	}
	const data = "project: a\nconfig:\n  controls:\n    provenance:\n      signers:\n        - name: ours # agreed\n          images:\n            - \"reg.example/*\"\n"
	got := added(t, data, Fragment{Config: FragmentConfig{Controls: signer("theirs")}})
	if want := data + "        - images:\n            - reg.example/*\n          name: theirs\n"; got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestWriteAdditionsOnAFileWithNoValue(t *testing.T) {
	after := []byte("project: a\n")
	for data, want := range map[string]string{"": "project: a\n", "# ours\n": "# ours\nproject: a\n"} {
		if got, err := WriteAdditions([]byte(data), nil, after); err != nil || string(got) != want {
			t.Errorf("WriteAdditions(%q) = %q, %v; want %q", data, got, err, want)
		}
	}
	if got, err := WriteAdditions([]byte("project: a\n"), nil, nil); err != nil || string(got) != "project: a\n" {
		t.Errorf("nothing to add gave %q, %v", got, err)
	}
}

// A file that is not what the merge read is refused rather than written into at the wrong place.
func TestWriteAdditionsRefusesAnotherShape(t *testing.T) {
	for name, data := range map[string]string{
		"not yaml":             "a: [",
		"a list":               "- a\n",
		"components is a word": "components: none\n",
		"components is a map":  "components: {a: b}\n",
		"project is a list":    "project: [a]\n",
		"an unlisted variable": "project: ${{ NOT_LISTED_HERE }}\n",
	} {
		t.Run(name, func(t *testing.T) {
			if out, err := WriteAdditions([]byte(data), []byte("project: a\n"), []byte("project: b\ncomponents:\n  - name: x\n")); err == nil {
				t.Errorf("wrote %q", out)
			}
		})
	}
}

// Settings a fragment supplies stay there: the descriptor gains the new control and the new entry of a
// list, and a control written under the older key `controllers:` keeps the others company.
func TestAnAdditionWritesOnlyTheNewControlSettings(t *testing.T) {
	signers := func(names ...string) ControllerSettings {
		var list []any
		for _, n := range names {
			list = append(list, map[string]any{"name": n})
		}
		return ControllerSettings{"signers": list}
	}
	before, err := Marshal(Model{Project: "a", Config: Config{Controls: map[string]ControllerSettings{"provenance": signers("theirs")}}})
	if err != nil {
		t.Fatal(err)
	}
	after, err := Marshal(Model{Project: "a", Config: Config{Controls: map[string]ControllerSettings{
		"provenance": signers("theirs", "found"), "tls": {"enabled": true}}}})
	if err != nil {
		t.Fatal(err)
	}
	const added = "    provenance:\n      signers:\n        - name: found\n    tls:\n      enabled: true\n"
	for data, want := range map[string]string{
		"project: a # ours\n": "project: a # ours\nconfig:\n  controls:\n" + added,
		"project: a\nconfig:\n  controllers:\n    sca:\n      enabled: true # ours\n": "project: a\nconfig:\n  controllers:\n    sca:\n      enabled: true # ours\n" + added,
	} {
		got, err := WriteAdditions([]byte(data), before, after)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("got:\n%s\nwant:\n%s", got, want)
		}
	}
}
