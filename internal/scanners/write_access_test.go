package scanners

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

const shellInjection = "yaml.github-actions.security.run-shell-injection.run-shell-injection"

// releaseWorkflow is dispatched by hand, and its Tag step inserts the event's name and the
// version input into its script. The run: key is on line 13 and the script on 14 and 15.
const releaseWorkflow = `name: release
on:
  workflow_dispatch:
    inputs:
      version:
        required: true
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Tag
        run: |
          echo "event ${{ github.event_name }}"
          git tag "${{ inputs.version }}"
      - name: After
        env:
          REF: ${{ github.head_ref }}
        run: echo done
`

// calledWorkflow is a reusable workflow whose step inserts its version input, on line 9.
const calledWorkflow = `on:
  workflow_call:
    inputs:
      version:
        type: string
jobs:
  build:
    steps:
      - run: echo "${{ inputs.version }}"
`

// shellInjectionAt is a Semgrep run-shell-injection finding on line of uri.
func shellInjectionAt(uri string, line int) sarif.Result {
	return sarif.Result{RuleID: shellInjection, Location: sarif.Location{URI: uri, StartLine: line}}
}

// markOne marks one finding on line of uri in a repository holding files, with cfg, and returns it.
func markOne(t *testing.T, files map[string]string, uri string, line int, cfg plugin.Config) sarif.Result {
	t.Helper()
	results := []sarif.Result{shellInjectionAt(uri, line)}
	markWriteAccess(writeTree(t, files), results, cfg)
	return results[0]
}

// wantLowered fails unless r is marked as set only by people with write access, naming values.
func wantLowered(t *testing.T, r sarif.Result, values ...string) {
	t.Helper()
	if r.Aside != sarif.AsideWriteAccess || r.WriteAccess == nil || !slices.Equal(r.WriteAccess.Values, values) ||
		r.WriteAccess.NotLowered != "" {
		t.Errorf("aside %q, write access %+v; want %q naming %q", r.Aside, r.WriteAccess, sarif.AsideWriteAccess, values)
	}
}

// wantKept fails unless r keeps its rank and records a reason holding why.
func wantKept(t *testing.T, r sarif.Result, why string) {
	t.Helper()
	if r.Aside != "" || r.WriteAccess == nil || len(r.WriteAccess.Values) != 0 ||
		!strings.Contains(r.WriteAccess.NotLowered, why) {
		t.Errorf("aside %q, write access %+v; want the rank kept because %q", r.Aside, r.WriteAccess, why)
	}
}

// The three shapes a step's values take where only people with write access set them: the event's
// name beside a dispatch input, the kind of ref, and a dispatch input read from the event. The
// flagged line may be the run: key or a line of its script.
func TestAShellInjectionOnlyWriteAccessSetsIsLowered(t *testing.T) {
	const wf = ".github/workflows/release.yml"
	files := map[string]string{wf: releaseWorkflow}
	wantLowered(t, markOne(t, files, wf, 13, nil), "github.event_name", "inputs.version")
	wantLowered(t, markOne(t, files, wf, 15, plugin.Config{"writeAccessInputs": "lower"}), "github.event_name", "inputs.version")

	ref := map[string]string{".github/workflows/tag.yaml": "on: [push, pull_request]\njobs:\n  t:\n    steps:\n" +
		"      - run: echo ${{ github.ref_type }} ${{github.ref_type}}\n"}
	r := []sarif.Result{shellInjectionAt(".github/workflows/tag.yaml", 5)}
	dir := writeTree(t, ref)
	r = append(r, shellInjectionAt("file://"+filepath.Join(dir, ".github/workflows/tag.yaml"), 5))
	markWriteAccess(dir, r, nil)
	wantLowered(t, r[0], "github.ref_type")
	wantLowered(t, r[1], "github.ref_type")

	event := map[string]string{".github/workflows/deploy.yml": "on:\n  workflow_dispatch:\n    inputs:\n      tag: {}\n" +
		"jobs:\n  d:\n    steps:\n      - run: >\n          deploy ${{ github.event.inputs.tag }}\n"}
	wantLowered(t, markOne(t, event, ".github/workflows/deploy.yml", 8, nil), "github.event.inputs.tag")

	// A step written once under an anchor and used by its alias is read where it is written.
	anchored := map[string]string{".github/workflows/a.yml": "x-step: &step\n  run: echo ${{ github.ref_type }}\non: push\n" +
		"jobs:\n  a:\n    steps:\n      - *step\n"}
	wantLowered(t, markOne(t, anchored, ".github/workflows/a.yml", 2, nil), "github.ref_type")
}

// A finding in a file that is neither a workflow nor a local action keeps its rank: a path outside
// the checkout, a subdirectory of the workflows, or an action other repositories may use.
func TestAFindingOutsideTheWorkflowsKeepsItsRank(t *testing.T) {
	files := map[string]string{
		".github/workflows/release.yml":   releaseWorkflow,
		".github/workflows/sub/inner.yml": releaseWorkflow,
		"action.yml":                      compatAction,
		"setup/action.yml":                compatAction,
	}
	for _, uri := range []string{"/elsewhere/release.yml", ".github/workflows/sub/inner.yml", "action.yml", "setup/action.yml",
		".github/actions/../../action.yml", ""} {
		wantKept(t, markOne(t, files, uri, 13, nil), "not a workflow")
	}
	// Another rule is left alone altogether.
	results := []sarif.Result{{RuleID: "yaml.github-actions.security.mutable-tag", Location: sarif.Location{URI: ".github/workflows/release.yml", StartLine: 13}}}
	markWriteAccess(writeTree(t, files), results, nil)
	if results[0].Aside != "" || results[0].WriteAccess != nil {
		t.Errorf("another rule was read: %+v", results[0])
	}
	// No checkout, no reading.
	none := []sarif.Result{shellInjectionAt(".github/workflows/release.yml", 13)}
	markWriteAccess("", none, nil)
	if none[0].Aside != "" || none[0].WriteAccess != nil {
		t.Errorf("a result with no checkout was read: %+v", none[0])
	}
}

// Any workflow in the repository that dispatches workflows keeps a finding that inserts a dispatch
// input at its rank, because an event the GITHUB_TOKEN triggers still runs a dispatched workflow.
func TestADispatcherInTheRepositoryKeepsTheRank(t *testing.T) {
	for name, dispatcher := range map[string]string{
		"gh":         "on: pull_request_target\njobs:\n  d:\n    steps:\n      - run: gh  workflow run release.yml -f version=x\n",
		"script":     "on: issue_comment\njobs:\n  d:\n    steps:\n      - uses: actions/github-script@v7\n        with:\n          script: github.rest.actions.createWorkflowDispatch({})\n",
		"api":        "on: push\njobs:\n  d:\n    steps:\n      - run: curl -X POST https://api.github.com/repos/o/r/dispatches\n",
		"trigger":    "on:\n  repository_dispatch:\n    types: [go]\njobs:\n  d:\n    steps:\n      - run: echo\n",
		"list":       "on: [push, repository_dispatch]\njobs: {}\n",
		"unparsable": "on: [repository_dispatch\n",
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{".github/workflows/release.yml": releaseWorkflow, ".github/workflows/other.yml": dispatcher}
			wantKept(t, markOne(t, files, ".github/workflows/release.yml", 13, nil),
				"a workflow in this repository dispatches workflows: .github/workflows/other.yml")
		})
	}
	// The dispatcher's own finding keeps its rank too.
	self := strings.Replace(releaseWorkflow, `git tag "${{ inputs.version }}"`, `gh workflow run x.yml -f v="${{ inputs.version }}"`, 1)
	wantKept(t, markOne(t, map[string]string{".github/workflows/release.yml": self}, ".github/workflows/release.yml", 13, nil),
		"dispatches workflows")
	// A step that inserts no dispatch input is lowered beside a dispatcher, which cannot choose its values.
	none := strings.Replace(releaseWorkflow, `git tag "${{ inputs.version }}"`, "gh workflow run x.yml", 1)
	wantLowered(t, markOne(t, map[string]string{".github/workflows/release.yml": none}, ".github/workflows/release.yml", 13, nil), "github.event_name")
}

// A reusable workflow's input is only as safe as what every caller in the repository passes it.
func TestACallerPassingAnotherValueKeepsTheRank(t *testing.T) {
	const called = ".github/workflows/build.yml"
	caller := func(with string) string {
		return "on: push\njobs:\n  x:\n    steps:\n      - run: echo\n  call:\n    uses: ./.github/workflows/build.yml\n" + with
	}
	for name, c := range map[string]struct{ caller, why string }{
		"needs": {caller("    with:\n      version: ${{ needs.x.outputs.y }}\n"), "a caller passes needs.x.outputs.y (.github/workflows/caller.yml)"},
		"mixed": {caller("    with:\n      VERSION: v${{ github.event_name }}-${{ github.head_ref }}\n"), "a caller passes github.head_ref"},
		"input": {"on:\n  workflow_call:\n    inputs:\n      v: {}\njobs:\n  call:\n    uses: ./.github/workflows/build.yml\n" +
			"    with:\n      version: ${{ inputs.v }}\n", "nothing in this repository calls .github/workflows/caller.yml"},
		"sequence":  {caller("    with:\n      version: [a]\n"), "a caller passes a value Draugr cannot read"},
		"withList":  {caller("    with: [a]\n"), "a caller passes a value Draugr cannot read"},
		"unparsed":  {"on: push\njobs: [\n", "a workflow in this repository does not parse: .github/workflows/caller.yml"},
		"elsewhere": {"on: push\njobs:\n  call:\n    uses: someone/else/.github/workflows/build.yml@v1\n", "another repository's workflow named build.yml"},
		"none":      {"on: push\njobs:\n  call:\n    uses: ./.github/workflows/other.yml\n", "nothing in this repository calls .github/workflows/build.yml"},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{called: calledWorkflow, ".github/workflows/caller.yml": c.caller}
			wantKept(t, markOne(t, files, called, 9, nil), c.why)
		})
	}
	// A default that inserts an expression of its own, for a caller that passes nothing.
	withDefault := strings.Replace(calledWorkflow, "type: string", "default: ${{ github.head_ref }}", 1)
	files := map[string]string{called: withDefault, ".github/workflows/caller.yml": caller("")}
	wantKept(t, markOne(t, files, called, 9, nil), "a caller leaves inputs.version to its default, which inserts github.head_ref")
}

// Every caller passes a value only people with write access set: a literal, a default, the
// event's name, or an input of a workflow that is itself dispatched by hand or called the same way.
func TestCallersPassingQualifyingValuesLower(t *testing.T) {
	files := map[string]string{
		".github/workflows/build.yml": strings.Replace(calledWorkflow, "type: string", "default: v1-${{ github.ref_type }}", 1),
		".github/workflows/literal.yml": "on: push\njobs:\n  call:\n    uses: ./.github/workflows/build.yml\n    with:\n      version: 1.2.3\n" +
			"  again:\n    uses: $/.github/workflows/build.yml\n",
		".github/workflows/manual.yml": "on:\n  workflow_dispatch:\n    inputs:\n      v: {}\njobs:\n  call:\n    uses: \"./.github/workflows/build.yml\"\n" +
			"    with:\n      version: ${{ github.event.inputs.v }}-${{ github.event_name }}\n",
		".github/workflows/middle.yml": "on:\n  workflow_call:\n    inputs:\n      v: {}\njobs:\n  call:\n    uses: ./.github/workflows/build.yml\n" +
			"    with:\n      version: ${{ inputs.v }}\n",
		".github/workflows/top.yml": "on: workflow_dispatch\njobs:\n  call:\n    uses: ./.github/workflows/middle.yml\n    with:\n      v: ${{ inputs.w }}\n",
	}
	wantLowered(t, markOne(t, files, ".github/workflows/build.yml", 9, nil), "inputs.version")
}

// Workflows that call each other in a cycle, or nest deeper than the bound, keep the rank, and the
// reading ends.
func TestCallersInACycleKeepTheRank(t *testing.T) {
	loop := func(next string) string {
		return "on:\n  workflow_call:\n    inputs:\n      version: {}\njobs:\n  call:\n    uses: ./.github/workflows/" + next +
			"\n    with:\n      version: ${{ inputs.version }}\n  build:\n    steps:\n      - run: echo ${{ inputs.version }}\n"
	}
	cycle := map[string]string{".github/workflows/a.yml": loop("b.yml"), ".github/workflows/b.yml": loop("a.yml")}
	wantKept(t, markOne(t, cycle, ".github/workflows/a.yml", 12, nil), "call each other in a cycle")

	// Each workflow is called by the next, b calls a and f calls e, so a's callers run five deep.
	deep := map[string]string{".github/workflows/a.yml": loop("none.yml")}
	names := []string{"a", "b", "c", "d", "e", "f"}
	for i, n := range names[1:] {
		deep[".github/workflows/"+n+".yml"] = loop(names[i] + ".yml")
	}
	wantKept(t, markOne(t, deep, ".github/workflows/a.yml", 12, nil), "more than 4 files deep")
	// Four deep is read to the end: e is dispatched by hand.
	delete(deep, ".github/workflows/f.yml")
	deep[".github/workflows/e.yml"] = strings.Replace(loop("d.yml"), "workflow_call:", "workflow_dispatch:", 1)
	wantLowered(t, markOne(t, deep, ".github/workflows/a.yml", 12, nil), "inputs.version")
}

// An expression anyone can set, a step whose line is not in a run: block, a step with no
// expression, and a workflow that does not parse each keep the rank.
func TestAnythingElseKeepsTheRank(t *testing.T) {
	const wf = ".github/workflows/release.yml"
	files := map[string]string{wf: releaseWorkflow}
	headRef := strings.Replace(releaseWorkflow, "github.event_name", "github.head_ref", 1)
	wantKept(t, markOne(t, map[string]string{wf: headRef}, wf, 13, nil), "the step inserts github.head_ref")
	wantKept(t, markOne(t, files, wf, 18, nil), "not in a step's run: block")
	wantKept(t, markOne(t, files, wf, 19, nil), "inserts no ${{ }} expression")
	wantKept(t, markOne(t, files, wf, 99, nil), "not in a step's run: block")
	wantKept(t, markOne(t, map[string]string{wf: "on: [push\n"}, wf, 1, nil), "does not parse")
	wantKept(t, markOne(t, map[string]string{wf: ""}, wf, 1, nil), "does not parse")
	wantKept(t, markOne(t, map[string]string{"README.md": "x"}, wf, 1, nil), "cannot be read")
	noTriggers := strings.Replace(releaseWorkflow, "on:\n  workflow_dispatch:", "true:\n  workflow_dispatch:", 1)
	wantKept(t, markOne(t, map[string]string{wf: noTriggers}, wf, 13, nil), "no on: triggers Draugr can read")
	bracket := strings.Replace(releaseWorkflow, "inputs.version", "inputs['version']", 1)
	wantKept(t, markOne(t, map[string]string{wf: bracket}, wf, 13, nil), "the step inserts inputs['version']")
}

// writeAccessInputs: report keeps the rank and says the setting kept it; any other value is refused
// by the schema before a scan, and read here as the default.
func TestTheSettingKeepsTheRank(t *testing.T) {
	const wf = ".github/workflows/release.yml"
	files := map[string]string{wf: releaseWorkflow}
	wantKept(t, markOne(t, files, wf, 13, plugin.Config{"writeAccessInputs": "report"}),
		"config.controls.sast.semgrep.writeAccessInputs is report")
}

// Two repositories of one component are each read from their own checkout: the same workflow path
// lowers in the one whose step qualifies and keeps its rank in the other.
func TestTwoRepositoriesAreEachReadOnTheirOwn(t *testing.T) {
	const wf = ".github/workflows/release.yml"
	good := writeTree(t, map[string]string{wf: releaseWorkflow})
	bad := writeTree(t, map[string]string{wf: releaseWorkflow,
		".github/workflows/bot.yml": "on: pull_request_target\njobs:\n  b:\n    steps:\n      - run: gh workflow run release.yml\n"})
	first := []sarif.Result{shellInjectionAt(wf, 13)}
	second := []sarif.Result{shellInjectionAt(wf, 13)}
	markWriteAccess(good, first, nil)
	markWriteAccess(bad, second, nil)
	wantLowered(t, first[0], "github.event_name", "inputs.version")
	wantKept(t, second[0], "dispatches workflows")
}

// The Semgrep parser runs the reading over every finding it returns.
func TestParseSemgrepReadsTheWorkflows(t *testing.T) {
	const wf = ".github/workflows/release.yml"
	dir := writeTree(t, map[string]string{wf: releaseWorkflow})
	sarifDoc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Semgrep OSS","rules":[{"id":"` + shellInjection + `"}]}},` +
		`"results":[{"ruleId":"` + shellInjection + `","level":"error","message":{"text":"x"},` +
		`"locations":[{"physicalLocation":{"artifactLocation":{"uri":"` + wf + `"},"region":{"startLine":13}}}]}]}]}`
	out := semgrepReports{SARIF: []byte(sarifDoc), JSON: []byte(`{"results":[],"errors":[],"paths":{"scanned":[]}}`)}.bytes()
	report, err := parseSemgrep(out, dir, plugin.Config{"config": filepath.Join(dir, "rules.yml")})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Results) != 1 {
		t.Fatalf("%d results", len(report.Results))
	}
	wantLowered(t, report.Results[0], "github.event_name", "inputs.version")
}

// An expression that joins values only people with write access set to literals the workflow's
// author wrote, with || and &&, can insert only one of them, so it counts as such a value. Any
// other operator, a function, a comparison or an index keeps the band.
func TestWriteAccessValueTakesLiteralFallbacks(t *testing.T) {
	for _, c := range []struct {
		expr   string
		inputs []string
		ok     bool
	}{
		{"github.event.inputs.app_channel || 'dev'", []string{"event:app_channel"}, true},
		{"matrix.os || inputs.os", []string{"os", "matrix:os"}, true},
		{"matrix.os.name", nil, false},
		{"matrix[0]", nil, false},
		{"inputs.version || 'it''s'", []string{"version"}, true},
		{"github.event_name == 'push' && 'release' || inputs.channel", nil, false},
		{"(inputs.a || inputs.b) && 'x' || 'y'", []string{"a", "b"}, true},
		{"github.ref_type && true || 1.5 || null", nil, true},
		{"github.head_ref || 'main'", nil, false},
		{"inputs.x || github.head_ref", nil, false},
		{"inputs.x == 'a'", nil, false},
		{"format('{0}', inputs.version)", nil, false},
		{"inputs.version || 'dev", nil, false},
		{"!inputs.flag", nil, false},
		{"inputs.list[0]", nil, false},
		{"(inputs.a", nil, false},
		{"inputs.a ||", nil, false},
		{"", nil, false},
	} {
		reads, ok := writeAccessValue(c.expr)
		inputs := slices.Clone(reads.inputs)
		for _, n := range reads.event {
			inputs = append(inputs, "event:"+n)
		}
		for _, n := range reads.matrix {
			inputs = append(inputs, "matrix:"+n)
		}
		if ok != c.ok || (ok && !slices.Equal(inputs, c.inputs)) {
			t.Errorf("writeAccessValue(%q) = %v, %t; want %v, %t", c.expr, inputs, ok, c.inputs, c.ok)
		}
	}
}

// compatAction is a local action whose step inserts its version input, on line 7.
const compatAction = `name: compat
inputs:
  version: { required: true }
runs:
  using: composite
  steps:
    - run: uv sync --python ${{ inputs.version }}
      shell: bash
`

const compatURI = ".github/actions/compat/action.yml"

// usesCompat is a workflow started by trigger whose job has strategy, a line of its own or empty, and
// uses the compat action by ref with the version value, or none where value is empty.
func usesCompat(trigger, strategy, ref, value string) string {
	s := "on: " + trigger + "\njobs:\n  test:\n"
	if strategy != "" {
		s += "    strategy: " + strategy + "\n"
	}
	s += "    steps:\n      - uses: " + ref + "\n"
	if value != "" {
		s += "        with:\n          version: " + value + "\n"
	}
	return s
}

const compatRef = "./.github/actions/compat"

// A local action's input is lowered where every step that uses the action passes a value written in
// the repository: a literal, a matrix of literals, its own default, or another action's input that is
// set the same way. A workflow that dispatches others changes nothing, since no value comes from a
// dispatch.
func TestALocalActionItsCallersGiveLiteralsIsLowered(t *testing.T) {
	files := map[string]string{
		compatURI:                       strings.Replace(compatAction, "required: true", `default: "3.11"`, 1),
		".github/workflows/literal.yml": usesCompat("push", "", compatRef+"/", `"3.12"`),
		".github/workflows/default.yml": usesCompat("pull_request_target", "", "$/.github/actions/compat", ""),
		".github/workflows/matrix.yml": usesCompat("pull_request", `{ matrix: { version: ["3.12", 3.13], os: "${{ fromJSON(needs.plan.outputs.os) }}" } }`,
			compatRef, "${{ matrix.version }}"),
		".github/workflows/include.yml": usesCompat("push", `{ matrix: { include: [{ VERSION: "3.9", os: linux }] } }`, compatRef, "${{ matrix.version }}"),
		".github/actions/outer/action.yaml": "inputs:\n  v: {}\nruns:\n  using: composite\n  steps:\n    - uses: ./.github/actions/compat\n" +
			"      with:\n        version: ${{ inputs.v }}\n",
		".github/workflows/outer.yml": "on: push\njobs:\n  o:\n    steps:\n      - uses: ./.github/actions/outer\n        with: { v: 3 }\n",
		".github/workflows/bot.yml":   "on: issue_comment\njobs:\n  b:\n    steps:\n      - run: gh workflow run literal.yml\n",
	}
	wantLowered(t, markOne(t, files, compatURI, 7, nil), "inputs.version")
}

// What one caller passes decides for the action: a value anyone may set, or one Draugr cannot trace,
// keeps the rank though the other caller passes a literal.
func TestALocalActionOneCallerLeavesOpenKeepsItsRank(t *testing.T) {
	matrix := func(m string) string { return usesCompat("push", m, compatRef, "${{ matrix.version }}") }
	for name, c := range map[string]struct{ caller, why string }{
		"head ref":       {usesCompat("pull_request_target", "", compatRef, "${{ github.head_ref }}"), "a caller passes github.head_ref (.github/workflows/other.yml)"},
		"output":         {usesCompat("push", "", compatRef, "${{ steps.v.outputs.v }}"), "a caller passes steps.v.outputs.v"},
		"whole matrix":   {matrix(`{ matrix: "${{ fromJSON(needs.p.outputs.m) }}" }`), "a caller passes matrix.version, and the job's matrix is not written out"},
		"no matrix":      {matrix(""), "the job's matrix is not written out"},
		"matrix key":     {matrix(`{ matrix: { version: "${{ fromJSON(inputs.v) }}" } }`), "does not list its values as literals"},
		"matrix value":   {matrix(`{ matrix: { version: ["3.1", "${{ github.head_ref }}"] } }`), "does not list its values as literals"},
		"matrix object":  {matrix(`{ matrix: { version: [{ name: a }] } }`), "does not list its values as literals"},
		"include":        {matrix(`{ matrix: { version: [1], include: "${{ fromJSON(inputs.v) }}" } }`), "takes its include from an expression"},
		"include value":  {matrix(`{ matrix: { version: [1], include: [{ os: "${{ github.head_ref }}" }] } }`), "an expression in its include"},
		"include object": {matrix(`{ matrix: { include: [{ version: [a] }] } }`), "does not list its values as literals"},
		"other key":      {matrix(`{ matrix: { os: [linux] } }`), "the job's matrix sets no such value"},
		"nested value":   {usesCompat("push", `{ matrix: { v: [{ n: 1 }] } }`, compatRef, "${{ matrix.v.n }}"), "a caller passes matrix.v.n"},
		"subfolder":      {usesCompat("push", "", "./src/.github/actions/compat", "1"), "in another place, which may be this one"},
		"outside":        {usesCompat("push", "", "./../src/.github/actions/compat", "1"), "in another place, which may be this one"},
		"repository":     {usesCompat("push", "", "acme/app/.github/actions/compat@v1", "1"), "in another place, which may be this one"},
		"unparsed":       {"on: push\njobs: [\n", "a workflow in this repository does not parse: .github/workflows/other.yml"},
		"default":        {usesCompat("push", "", compatRef, ""), "a caller leaves inputs.version to its default, which inserts github.actor"},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{
				compatURI:                       strings.Replace(compatAction, "required: true", `default: "${{ github.actor }}"`, 1),
				".github/workflows/literal.yml": usesCompat("push", "", compatRef, `"3.12"`),
				".github/workflows/other.yml":   c.caller,
			}
			wantKept(t, markOne(t, files, compatURI, 7, nil), c.why)
		})
	}
}

// What the repository holds beside the callers decides too: no caller at all, an action elsewhere
// that uses this one, one that does not parse, a cycle, and a link to the action.
func TestALocalActionItsRepositoryLeavesOpenKeepsItsRank(t *testing.T) {
	inner := "inputs:\n  version: {}\nruns:\n  using: composite\n  steps:\n    - uses: ./.github/actions/compat\n" +
		"      with:\n        version: ${{ inputs.version }}\n"
	for name, c := range map[string]struct {
		files map[string]string
		why   string
	}{
		"no caller":      {map[string]string{".github/workflows/ci.yml": "on: push\njobs: {}\n"}, "nothing in this repository calls " + compatURI},
		"no workflows":   {nil, "cannot be listed"},
		"root action":    {map[string]string{".github/workflows/ci.yml": "on: push\n", "action.yml": inner}, "the action action.yml is outside .github/actions"},
		"does not parse": {map[string]string{".github/workflows/ci.yml": "on: push\n", "tools/x/action.yaml": "a: [\n"}, "an action in this repository does not parse: tools/x/action.yaml"},
		"cycle":          {map[string]string{".github/workflows/ci.yml": "on: push\n", ".github/actions/loop/action.yml": strings.Replace(inner, "compat", "loop", 1)}, "nothing in this repository calls"},
		"action matrix": {map[string]string{".github/workflows/ci.yml": "on: push\n", ".github/actions/o/action.yml": strings.Replace(inner, "inputs.version }}", "matrix.v }}", 1)},
			"a caller passes matrix.v, and an action reads the matrix of whatever job uses it"},
		"remote from an action": {map[string]string{".github/workflows/ci.yml": "on: push\n", "x/action.yml": strings.Replace(inner, "./.github", "a/b/.github", 1)},
			"in another place, which may be this one (x/action.yml)"},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{compatURI: compatAction}
			for k, v := range c.files {
				files[k] = v
			}
			wantKept(t, markOne(t, files, compatURI, 7, nil), c.why)
		})
	}

	// Two actions that use each other end the reading.
	a := strings.Replace(inner, "compat", "b", 1) + "    - run: echo ${{ inputs.version }}\n"
	b := strings.Replace(inner, "compat", "a", 1)
	loop := map[string]string{".github/workflows/ci.yml": "on: push\n", ".github/actions/a/action.yml": a, ".github/actions/b/action.yml": b}
	wantKept(t, markOne(t, loop, ".github/actions/a/action.yml", 9, nil), "call each other in a cycle")

	dir := writeTree(t, map[string]string{compatURI: compatAction, ".github/workflows/ci.yml": usesCompat("push", "", "./ci/compat", "1")})
	if err := os.Symlink(filepath.Join(dir, ".github", "actions"), filepath.Join(dir, "ci")); err != nil {
		t.Skip("no symbolic links here:", err)
	}
	r := []sarif.Result{shellInjectionAt(compatURI, 7)}
	markWriteAccess(dir, r, nil)
	wantKept(t, r[0], "through a link, ci/compat")
}

// A dispatch input stays one however many callers it passes through, so a workflow or an action that
// dispatches workflows keeps the rank. Without one it is lowered, read as inputs or from the event.
func TestADispatchInputIsFollowedThroughALocalAction(t *testing.T) {
	outer := "inputs:\n  v: {}\nruns:\n  using: composite\n  steps:\n    - uses: ./.github/actions/compat\n      with:\n        version: ${{ inputs.v }}\n"
	top := func(value string) string {
		return "on: workflow_dispatch\njobs:\n  o:\n    steps:\n      - uses: ./.github/actions/outer\n        with:\n          v: " + value + "\n"
	}
	for _, value := range []string{"${{ inputs.v }}", "${{ github.event.inputs.v }}"} {
		files := map[string]string{compatURI: compatAction, ".github/actions/outer/action.yml": outer, ".github/workflows/top.yml": top(value)}
		wantLowered(t, markOne(t, files, compatURI, 7, nil), "inputs.version")

		files[".github/actions/bot/action.yml"] = "runs:\n  using: composite\n  steps:\n    - run: gh workflow run top.yml\n      shell: bash\n"
		wantKept(t, markOne(t, files, compatURI, 7, nil), "an action in this repository dispatches workflows: .github/actions/bot/action.yml")

		delete(files, ".github/actions/bot/action.yml")
		files[".github/workflows/bot.yml"] = "on: issue_comment\njobs:\n  b:\n    steps:\n      - run: gh workflow run top.yml\n"
		wantKept(t, markOne(t, files, compatURI, 7, nil), "a workflow in this repository dispatches workflows: .github/workflows/bot.yml")

		files[".github/workflows/bot.yml"] = "on: issue_comment\njobs:\n  b:\n    steps:\n      - run: ./ci/bot.sh\n"
		wantKept(t, markOne(t, files, compatURI, 7, nil), "can start .github/workflows/bot.yml through issue_comment, and its job b sets no permissions")

		files[".github/workflows/top.yml"] = top("v1")
		wantLowered(t, markOne(t, files, compatURI, 7, nil), "inputs.version")
	}
	// The event's input inserted by the action itself is the dispatch's, not the action's own.
	event := map[string]string{compatURI: strings.Replace(compatAction, "inputs.version", "github.event.inputs.version", 1),
		".github/workflows/ci.yml": usesCompat("workflow_dispatch", "", compatRef, "${{ github.head_ref }}")}
	wantLowered(t, markOne(t, event, compatURI, 7, nil), "github.event.inputs.version")
	event[".github/workflows/bot.yml"] = "on: issue_comment\njobs:\n  b:\n    steps:\n      - run: gh workflow run ci.yml\n"
	wantKept(t, markOne(t, event, compatURI, 7, nil), "dispatches workflows")
}

// A step in a workflow that inserts its own job's matrix is read the same way, and one written once
// and run by two jobs through an alias is read in both.
func TestAWorkflowStepReadsItsJobsMatrix(t *testing.T) {
	const wf = ".github/workflows/ci.yml"
	ci := func(matrix string) map[string]string {
		return map[string]string{wf: "on: pull_request\njobs:\n  t:\n    strategy: { matrix: " + matrix + " }\n    steps:\n      - run: test ${{ matrix.go }}\n"}
	}
	wantLowered(t, markOne(t, ci("{ go: [1.26, 1.27] }"), wf, 6, nil), "matrix.go")
	wantKept(t, markOne(t, ci(`"${{ fromJSON(github.event.pull_request.body) }}"`), wf, 6, nil), "the step inserts matrix.go, and the job's matrix is not written out")
	wantKept(t, markOne(t, ci(`{ go: [1], include: [*a] }`), wf, 6, nil), "does not parse")

	two := func(second string) map[string]string {
		return map[string]string{wf: "on: push\njobs:\n  a:\n    strategy: { matrix: { go: [1] } }\n    steps:\n      - &s\n        run: test ${{ matrix.go }}\n" +
			"  b:\n    strategy: { matrix: { go: " + second + " } }\n    steps:\n      - *s\n"}
	}
	wantLowered(t, markOne(t, two("[2]"), wf, 7, nil), "matrix.go")
	wantKept(t, markOne(t, two(`"${{ fromJSON(github.head_ref) }}"`), wf, 7, nil), "does not list its values as literals")

	// An include that holds itself ends the reading.
	self := "on: push\njobs:\n  t:\n    strategy:\n      matrix:\n        include:\n          - &i\n            go: 1\n            x: [*i]\n    steps:\n      - run: test ${{ matrix.go }}\n"
	wantKept(t, markOne(t, map[string]string{wf: self}, wf, 11, nil), "")

	// A reusable workflow called with the caller's matrix.
	called := map[string]string{".github/workflows/build.yml": calledWorkflow,
		wf: "on: push\njobs:\n  c:\n    strategy: { matrix: { v: [a, b] } }\n    uses: ./.github/workflows/build.yml\n    with: { version: \"${{ matrix.v }}\" }\n"}
	wantLowered(t, markOne(t, called, ".github/workflows/build.yml", 9, nil), "inputs.version")
}

// A dispatch input is lowered only where every workflow that somebody without write access can start
// shows that its run cannot dispatch one: permissions on each job that leave out actions: write, and
// no secret of its own. What the run does is not read, so a dispatch hidden in a script changes nothing.
func TestAWorkflowOthersCanStartKeepsADispatchInputsRank(t *testing.T) {
	const wf, other = ".github/workflows/release.yml", ".github/workflows/other.yml"
	started := func(on, rest string) string {
		return "on: " + on + "\n" + rest
	}
	const job = "jobs:\n  j:\n    steps:\n      - run: ./ci/bot.sh\n"
	const readOnly = "permissions:\n  contents: read\n" + job
	for name, c := range map[string]struct{ other, why string }{
		"no permissions":     {started("pull_request_target", job), "can start " + other + " through pull_request_target, and its job j sets no permissions"},
		"issue_comment":      {started("issue_comment", job), "through issue_comment"},
		"workflow_run":       {started("{ workflow_run: { workflows: [CI] } }", job), "through workflow_run"},
		"review":             {started("[push, pull_request_review]", job), "through pull_request_review"},
		"unknown event":      {started("some_new_event", job), "through some_new_event"},
		"write-all":          {started("issues", "permissions: write-all\n"+job), "may include actions: write"},
		"empty":              {started("issues", "permissions:\n"+job), "may include actions: write"},
		"actions":            {started("issues", "permissions: { Actions: write }\n"+job), "its job j has Actions: write"},
		"actions expression": {started("issues", "permissions: { actions: \"${{ vars.A }}\" }\n"+job), "its job j has actions: ${{ vars.A }}"},
		"id-token":           {started("issues", "permissions: { id-token: write }\n"+job), "its job j has id-token: write"},
		"one job of two":     {started("issues", readOnly+"  k:\n    permissions: { actions: write }\n    steps: []\n"), "its job k has actions: write"},
		"secret":             {started("issues", readOnly+"    env: { T: \"${{ secrets.BOT }}\" }\n"), "it reads a secret"},
		"secret by prefix":   {started("issues", readOnly+"    env: { T: \"${{ secrets.GITHUB_TOKEN_X }}\" }\n"), "it reads a secret"},
		"secret by index":    {started("issues", readOnly+"    env: { T: \"${{ SECRETS['BOT'] }}\" }\n"), "it reads a secret"},
		"inherited":          {started("issues", "permissions: {}\njobs:\n  j:\n    uses: a/b/.github/workflows/c.yml@v1\n    secrets: inherit\n"), "it reads a secret"},
		"secret escaped":     {started("issues", readOnly+"    env: { T: \"${{ \\x73ecrets.BOT }}\" }\n"), "it reads a secret"},
		"merge key":          {started("issues", "x: &x { permissions: write-all }\npermissions: {}\njobs:\n  j:\n    <<: *x\n"), "it merges one mapping into another"},
		"alias key":          {started("issues", "name: &a actions\npermissions: { *a : write }\n"+job), "its job j has actions: write"},
		"alias trigger":      {"name: &push issue_comment\non: { *push : {} }\n" + job, "through issue_comment"},
		"unknown scope":      {started("issues", "permissions: { workflows: write }\n"+job), "its job j has workflows: write"},
		"cache-mode":         {started("pull_request_target", "cache-mode: write\n"+readOnly), "it sets cache-mode"},
		"pull request":       {started("pull_request", job), "through pull_request, and its job j sets no permissions"},
		"no jobs":            {started("issues", "permissions: {}\n"), "no jobs Draugr can read"},
		"no triggers":        {job, other + " has no on: triggers Draugr can read"},
		"unparsed":           {"on: push\njobs: [\n", "a workflow in this repository does not parse: " + other},
	} {
		t.Run(name, func(t *testing.T) {
			wantKept(t, markOne(t, map[string]string{wf: releaseWorkflow, other: c.other}, wf, 13, nil), c.why)
		})
	}
	for name, o := range map[string]string{
		"workflow permissions": started("pull_request_target", readOnly+"    env: { T: \"${{ secrets.GITHUB_TOKEN }}\" }\n"),
		"job permissions":      started("issues", "jobs:\n  j:\n    permissions: { issues: write, actions: read, id-token: none }\n    steps: []\n"),
		"pull request":         started("[push, pull_request]", readOnly),
		"none":                 started("issue_comment", "permissions: {}\n"+job),
		"read-all":             started("workflow_run", "permissions: read-all\n"+job),
		"insider events":       started("[push, create, delete, release, merge_group, schedule, workflow_dispatch, workflow_call]", job),
	} {
		t.Run(name, func(t *testing.T) {
			wantLowered(t, markOne(t, map[string]string{wf: releaseWorkflow, other: o}, wf, 13, nil), "github.event_name", "inputs.version")
		})
	}
	// A step that inserts no input does not turn on who can dispatch one.
	files := map[string]string{other: started("issues", job), ".github/workflows/t.yml": "on: push\njobs:\n  t:\n    steps:\n      - run: echo ${{ github.ref_type }}\n"}
	wantLowered(t, markOne(t, files, ".github/workflows/t.yml", 5, nil), "github.ref_type")
}
