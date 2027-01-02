package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"errors"

	"github.com/draugr-dev/draugr/internal/builtins"
	"github.com/draugr-dev/draugr/internal/sagatest"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/skald"
	"github.com/draugr-dev/draugr/pkg/surveyor"
)

// A client should never be able to start a scan unless the operator said so: a scan clones
// repositories, executes external tools and reaches the network.
func TestScanIsNotExposedUnlessAllowed(t *testing.T) {
	for _, tc := range []struct {
		mode     ScanMode
		wantScan bool
	}{{ScanOff, false}, {ScanEffects, true}, {ScanAsk, true}, {ScanAlways, true}, {"", false}} {
		names := toolNames(t, Options{Registry: builtins.Registry(), Scan: tc.mode, Root: t.TempDir()})
		if got := names["scan"]; got != tc.wantScan {
			t.Errorf("scan=%q: exposed=%v, want %v (tools: %v)", tc.mode, got, tc.wantScan, names)
		}
		// The read-only tools are always there.
		for _, want := range []string{"list_controls", "get_saga_schema", "validate_saga", "propose_saga", "summarize_report", "feeds_status"} {
			if !names[want] {
				t.Errorf("scan=%q: missing %q", tc.mode, want)
			}
		}
	}
}

// The instructions are what a client shows the model, so a read-only server has to say so,
// otherwise the model plans around a scan it can't run.
func TestInstructionsDescribeTheScanMode(t *testing.T) {
	if off := instructions(ScanOff); !strings.Contains(off, "not enabled") {
		t.Errorf("read-only instructions should say scanning is unavailable:\n%s", off)
	}
	if ask := instructions(ScanAsk); !strings.Contains(ask, "approve") {
		t.Errorf("ask mode should warn that each call is approved:\n%s", ask)
	}
	if always := instructions(ScanAlways); strings.Contains(always, "not enabled") ||
		strings.Contains(always, "approve") {
		t.Errorf("always mode should promise neither:\n%s", always)
	}
}

func TestParseScanMode(t *testing.T) {
	for in, want := range map[string]ScanMode{"": ScanOff, "off": ScanOff, "effects": ScanEffects, "ask": ScanAsk, "always": ScanAlways} {
		got, err := ParseScanMode(in)
		if err != nil || got != want {
			t.Errorf("ParseScanMode(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := ParseScanMode("yes"); err == nil {
		t.Error("want an error for an unknown mode")
	}
}

func TestNewServerRequiresARegistry(t *testing.T) {
	if _, err := NewServer(Options{}); err == nil {
		t.Error("want an error without a registry")
	}
}

func toolNames(t *testing.T, opts Options) map[string]bool {
	t.Helper()
	srv, err := NewServer(opts)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctx := context.Background()
	clientT, serverT := mcp.NewInMemoryTransports()
	if _, err := srv.Connect(ctx, serverT, nil); err != nil {
		t.Fatalf("server connect: %v", err)
	}
	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	sess, err := c.Connect(ctx, clientT, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer func() { _ = sess.Close() }()

	res, err := sess.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	out := map[string]bool{}
	for _, tool := range res.Tools {
		if tool.Description == "" {
			t.Errorf("tool %q has no description; the model chooses tools by reading these", tool.Name)
		}
		out[tool.Name] = true
	}
	return out
}

func TestListControls(t *testing.T) {
	out := ListControls(builtins.Registry())
	if len(out.Controls) == 0 {
		t.Fatal("no controls")
	}
	byName := map[string]Control{}
	for _, c := range out.Controls {
		byName[c.Name] = c
		if c.Purpose == "" {
			t.Errorf("%s has no purpose; an agent picks controls by reading it", c.Name)
		}
	}
	sast, ok := byName["sast"]
	if !ok {
		t.Fatalf("no sast control in %v", byName)
	}
	if len(sast.DefaultScanners) == 0 {
		t.Error("sast should report its default scanners")
	}
	// gosec backs sast but isn't a default, so it must be reported as opt-in. An agent that
	// enables it as if it were a default writes a Saga that silently does nothing.
	if len(sast.OptInScanners) == 0 {
		t.Errorf("sast should report opt-in scanners, got %+v", sast)
	}
	if out.Hint == "" {
		t.Error("capability without a way to use it is half an answer")
	}
}

// misspelledKey is built rather than written so the spell checker doesn't flag the fixture;
// a typo'd field is exactly what this test needs the descriptor to contain.
var misspelledKey = "nm" + "ae"

func TestValidateSaga(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.saga.yaml")
	if err := os.WriteFile(good, []byte(
		"project: app\nrelease:\n  version: \"1.0\"\ncomponents:\n  - name: api\n    repositories:\n      - url: .\nconfig:\n  controllers:\n    secrets:\n      enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, out, err := ValidateSagaTool(context.Background(), nil, ValidateInput{Path: good})
	if err != nil {
		t.Fatalf("valid descriptor returned an error: %v", err)
	}
	if !out.Valid {
		t.Fatalf("want valid, got %+v", out)
	}
	if len(out.Components) != 1 || out.Components[0] != "api" {
		t.Errorf("components = %v", out.Components)
	}
	if len(out.Controls) != 1 || out.Controls[0] != "secrets" {
		t.Errorf("controls = %v", out.Controls)
	}

	// A bad descriptor is an answer, not a tool failure. An error would tell the agent the call went
	// wrong rather than the file.
	_, bad, err := ValidateSagaTool(context.Background(), nil, ValidateInput{Content: "release:\n  " + misspelledKey + ": typo\n"})
	if err != nil {
		t.Fatalf("an invalid descriptor should not be a tool error: %v", err)
	}
	if bad.Valid || bad.Error == "" {
		t.Errorf("want invalid with a reason, got %+v", bad)
	}

	for _, in := range []ValidateInput{{}, {Path: "a", Content: "b"}} {
		if _, _, err := ValidateSagaTool(context.Background(), nil, in); err == nil {
			t.Errorf("%+v should be rejected", in)
		}
	}
}

func TestSummarizeRanksAndCaps(t *testing.T) {
	rep := sarif.Report{
		Results: []sarif.Result{
			{RuleID: "low", Level: sarif.LevelNote, Priority: "P4", Message: "meh"},
			{RuleID: "CVE-1", Level: sarif.LevelError, Priority: "P1", Message: "bad",
				Location: sarif.Location{URI: "go.mod", StartLine: 3}, Score: 9.1, HasScore: true},
			{RuleID: "mid", Level: sarif.LevelWarning, Priority: "P2", Message: "meh"},
		},
	}
	out := summarized(rep, "", 0)
	if out.Total != 3 || out.Returned != 3 {
		t.Errorf("total/returned = %d/%d, want 3/3", out.Total, out.Returned)
	}
	if out.Findings[0].RuleID != "CVE-1" {
		t.Errorf("most urgent first: got %v", out.Findings[0])
	}
	if out.Findings[0].Location != "go.mod:3" {
		t.Errorf("location = %q, want go.mod:3", out.Findings[0].Location)
	}
	// The derived advisory link is how an agent finds out what a rule means without asking us.
	if out.Findings[0].HelpURI == "" {
		t.Error("a CVE should carry a help link")
	}

	// Filtering narrows the list, not the counts: the rest of the backlog didn't vanish.
	narrowed := summarized(rep, "p2", 0)
	if narrowed.Returned != 2 {
		t.Errorf("returned = %d, want 2", narrowed.Returned)
	}
	if narrowed.Total != 3 {
		t.Errorf("total = %d, want the whole report's 3", narrowed.Total)
	}

	// Truncation has to announce itself, or the agent reads a partial list as complete.
	capped := summarized(rep, "", 1)
	if len(capped.Findings) != 1 || capped.Note == "" {
		t.Errorf("capped = %+v, want 1 finding and a note", capped)
	}
}

// An unprioritized finding must survive a priority filter: dropping it would answer a different
// question than the one asked, and Sagas without classification are common.
func TestSummarizeKeepsUnprioritizedFindings(t *testing.T) {
	rep := sarif.Report{Results: []sarif.Result{{RuleID: "r", Level: sarif.LevelError, Message: "m"}}}
	if out := summarized(rep, "p1", 0); out.Returned != 1 {
		t.Errorf("returned = %d, want the unprioritized finding kept", out.Returned)
	}
}

func TestSummarizeReportToolReadsAFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "results.sarif")
	data, err := sarif.Report{Tool: "trivy", Results: []sarif.Result{
		{RuleID: "CVE-1", Level: sarif.LevelError, Message: "bad"},
	}}.MarshalSARIF()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	_, out, err := SummarizeReportTool(context.Background(), nil, SummarizeInput{Path: path})
	if err != nil {
		t.Fatalf("SummarizeReportTool: %v", err)
	}
	if out.Total != 1 || out.Findings[0].RuleID != "CVE-1" {
		t.Errorf("out = %+v", out)
	}

	if _, _, err := SummarizeReportTool(context.Background(), nil, SummarizeInput{}); err == nil {
		t.Error("want an error without a path")
	}
	if _, _, err := SummarizeReportTool(context.Background(), nil, SummarizeInput{Path: filepath.Join(dir, "nope")}); err == nil {
		t.Error("want an error for a missing file")
	}
	// report.json is valid JSON, so it would parse as a SARIF log holding nothing and summarize as
	// a clean scan. The error has to say which file holds the findings.
	bad := filepath.Join(dir, "report.json")
	if err := os.WriteFile(bad, []byte(`{"draugr": {"version": "dev"}, "project": "shop", "verdict": "fail"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err = SummarizeReportTool(context.Background(), nil, SummarizeInput{Path: bad})
	if err == nil || !strings.Contains(err.Error(), "results.sarif") {
		t.Errorf("error should point at the right artifact, got %v", err)
	}
}

func TestScanToolRejectsAMissingPath(t *testing.T) {
	h := scanTool(builtins.Registry(), ScanAlways, nil)
	if _, _, err := h(context.Background(), nil, ScanInput{}); err == nil {
		t.Error("want an error without a path")
	}
	if _, _, err := h(context.Background(), nil, ScanInput{Path: "does-not-exist.saga.yaml"}); err == nil {
		t.Error("want an error for an unloadable descriptor")
	}
}

// Exercise the registered handlers the way a client does, the wiring between a tool's declared
// schema and its handler is exactly what a unit test on the handler can't catch.
func TestToolsAnswerOverASession(t *testing.T) {
	ctx := context.Background()
	sess := connect(t, Options{Registry: builtins.Registry(), Root: t.TempDir()})

	res, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "list_controls"})
	if err != nil {
		t.Fatalf("list_controls: %v", err)
	}
	if res.IsError {
		t.Fatalf("list_controls errored: %+v", res.Content)
	}
	var controls ControlsOutput
	decode(t, res, &controls)
	if len(controls.Controls) == 0 {
		t.Error("no controls came back")
	}

	res, err = sess.CallTool(ctx, &mcp.CallToolParams{Name: "get_saga_schema"})
	if err != nil {
		t.Fatalf("get_saga_schema: %v", err)
	}
	var schema SchemaOutput
	decode(t, res, &schema)
	if len(schema.Fields) == 0 {
		t.Error("no outline came back")
	}

	// A tool error must arrive as a tool error, not a transport failure: the model has to be
	// able to read it and correct itself.
	res, err = sess.CallTool(ctx, &mcp.CallToolParams{
		Name: "summarize_report", Arguments: map[string]any{"path": ""},
	})
	if err != nil {
		t.Fatalf("a bad argument should not break the protocol: %v", err)
	}
	if !res.IsError {
		t.Error("want IsError for a missing path")
	}
}

// A Saga with no controls enabled exercises the whole scan path. Load, run, evaluate, rank, without
// needing a scanner binary or a network.
func TestScanToolReturnsAVerdict(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.saga.yaml")
	if err := os.WriteFile(path, []byte(
		"project: app\nrelease:\n  version: \"1.0\"\ncomponents:\n  - name: api\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, out, err := scanTool(builtins.Registry(), ScanAlways, nil)(context.Background(), nil, ScanInput{Path: path})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if out.Verdict != "pass" {
		t.Errorf("verdict = %q, want pass with nothing enabled", out.Verdict)
	}
	if out.Total != 0 {
		t.Errorf("total = %d, want 0", out.Total)
	}
}

// The failure this guards against is not a wrong verdict. It is a right one being read as the
// answer to a broader question than Draugr asked. A component declaring an image with the images
// control off passes, and the pass must arrive saying so.
func TestScanToolSaysWhatItDidNotLookAt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "uncovered.saga.yaml")
	if err := os.WriteFile(path, []byte(
		"project: app\nrelease:\n  version: \"1.0\"\ncomponents:\n"+
			"  - name: api\n    images:\n      - image: registry.example.com/api:1.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, out, err := scanTool(builtins.Registry(), ScanAlways, nil)(context.Background(), nil, ScanInput{Path: path})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if out.Verdict != "pass" {
		t.Fatalf("verdict = %q, want pass with nothing enabled", out.Verdict)
	}
	want := []string{"api declares the images surface, and the images control is not enabled"}
	if !slices.Equal(out.Uncovered, want) {
		t.Errorf("uncovered = %q, want %q", out.Uncovered, want)
	}
	if out.Unexamined == "" {
		t.Error("a verdict with no statement of its own boundary is the whole defect")
	}
	if out.Controls == nil {
		t.Error("controls must be present even when empty, so the caller sees the scope was none")
	}
}

func TestSortFindingsBreaksTies(t *testing.T) {
	fs := []Finding{
		{Priority: "P1", Severity: "high", RankedSeverity: "high", Score: 7},
		{Priority: "P1", Severity: "high", RankedSeverity: "high", Score: 9}, // same priority and severity, higher score
		// Same priority, worse ranked severity, and a scanner's rating below both: the order is the
		// report's, which reads the ranked one.
		{Priority: "P1", Severity: "medium", RankedSeverity: "critical"},
	}
	sortFindings(fs)
	if fs[0].RankedSeverity != "critical" {
		t.Errorf("ranked severity should break a priority tie: %+v", fs)
	}
	if fs[1].Score != 9 {
		t.Errorf("score should break a severity tie: %+v", fs)
	}
}

func connect(t *testing.T, opts Options) *mcp.ClientSession {
	t.Helper()
	srv, err := NewServer(opts)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctx := context.Background()
	clientT, serverT := mcp.NewInMemoryTransports()
	if _, err := srv.Connect(ctx, serverT, nil); err != nil {
		t.Fatalf("server connect: %v", err)
	}
	sess, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).
		Connect(ctx, clientT, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return sess
}

func decode(t *testing.T, res *mcp.CallToolResult, into any) {
	t.Helper()
	data, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("marshal structured content: %v", err)
	}
	if err := json.Unmarshal(data, into); err != nil {
		t.Fatalf("decode %T: %v", into, err)
	}
}

// In ask mode a scan must not happen unless the user agreed. Fail closed, and say how to proceed. A
// client that can't prompt is common, and "unsupported" alone helps nobody.
func TestAskModeRefusesWithoutApproval(t *testing.T) {
	// A readable descriptor, because the prompt is built from one: a missing file would fail on
	// the load and never reach the consent path this test is about.
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.saga.yaml")
	if err := os.WriteFile(path, []byte(
		"project: app\nrelease:\n  version: \"1.0\"\ncomponents:\n  - name: api\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := scanTool(builtins.Registry(), ScanAsk, nil)
	_, _, err := h(context.Background(), nil, ScanInput{Path: path})
	if err == nil {
		t.Fatal("want a refusal when there's no session to ask through")
	}
	if !strings.Contains(err.Error(), "--scan=always") {
		t.Errorf("the refusal should name the way forward, got: %v", err)
	}
	// A client that never declared elicitation support gets a message naming its own limitation.
	req := &mcp.CallToolRequest{}
	if _, _, err := h(context.Background(), req, ScanInput{Path: path}); err == nil {
		t.Error("want a refusal without a session")
	}
	// Always mode doesn't consult anyone, so it gets past consent and fails on the descriptor.
	_, _, err = scanTool(builtins.Registry(), ScanAlways, nil)(context.Background(), nil,
		ScanInput{Path: "does-not-exist.saga.yaml"})
	if err == nil || strings.Contains(err.Error(), "approval") {
		t.Errorf("always mode should not ask for approval, got: %v", err)
	}
}

func TestSagaDescriptorsAreExposedAsResources(t *testing.T) {
	root := t.TempDir()
	write := func(rel string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("project: app\nrelease:\n  version: \"1.0\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("draugr.saga.yaml")
	write("services/api/azure.saga.yaml")
	write("node_modules/pkg/other.saga.yaml") // dependency tree: not ours
	write("README.md")

	sess := connect(t, Options{Registry: builtins.Registry(), Root: root})
	res, err := sess.ListResources(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListResources: %v", err)
	}
	names := map[string]string{}
	for _, r := range res.Resources {
		names[r.Name] = r.URI
		if r.Description == "" {
			t.Errorf("%s has no description; that's what tells the model to read it", r.Name)
		}
	}
	if _, ok := names["draugr.saga.yaml"]; !ok {
		t.Errorf("top-level descriptor missing: %v", names)
	}
	if _, ok := names["services/api/azure.saga.yaml"]; !ok {
		t.Errorf("nested descriptor missing: %v", names)
	}
	if _, ok := names["node_modules/pkg/other.saga.yaml"]; ok {
		t.Errorf("a dependency's descriptor is not ours to advertise: %v", names)
	}
	if len(names) != 2 {
		t.Errorf("resources = %v, want exactly the two descriptors", names)
	}

	// And it reads back.
	read, err := sess.ReadResource(context.Background(),
		&mcp.ReadResourceParams{URI: names["draugr.saga.yaml"]})
	if err != nil {
		t.Fatalf("ReadResource: %v", err)
	}
	if len(read.Contents) != 1 || !strings.Contains(read.Contents[0].Text, "release:") {
		t.Errorf("contents = %+v", read.Contents)
	}
	if read.Contents[0].MIMEType != "application/yaml" {
		t.Errorf("mime = %q", read.Contents[0].MIMEType)
	}
}

// Discovery is bounded: descriptors live near the top of a repo, and walking a monorepo to find
// one costs more than it returns.
func TestDiscoveryStopsAtDepth(t *testing.T) {
	root := t.TempDir()
	deep := filepath.Join(root, "a", "b", "c", "d", "e")
	if err := os.MkdirAll(deep, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deep, "deep.saga.yaml"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	found, err := findSagas(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 0 {
		t.Errorf("found %v, want nothing that deep", found)
	}
}

// The approval round trip, against a client that actually answers. Accept runs the scan;
// decline must not.
func TestAskModeHonorsTheAnswer(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.saga.yaml")
	// No control enabled, so the handshake is exercised without a scanner binary or a network.
	// What the prompt says about a real descriptor is TestDescribeScan's job.
	if err := os.WriteFile(path, []byte(
		"project: app\nrelease:\n  version: \"1.0\"\ncomponents:\n  - name: api\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		action  string
		wantErr bool
	}{{"accept", false}, {"decline", true}, {"cancel", true}} {
		t.Run(tc.action, func(t *testing.T) {
			var asked string
			var sent *mcp.ElicitParams
			sess := connectWith(t,
				Options{Registry: builtins.Registry(), Scan: ScanAsk, Root: dir},
				&mcp.ClientOptions{
					ElicitationHandler: func(_ context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
						asked = req.Params.Message
						// Captured, not asserted here: this runs on the client's goroutine, and
						// a t.Fatal on it kills that goroutine mid-RPC, so the call never gets
						// an answer and the test deadlocks instead of failing.
						sent = req.Params
						return &mcp.ElicitResult{Action: tc.action}, nil
					},
				})
			res, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
				Name: "scan", Arguments: map[string]any{"path": path},
			})
			if err != nil {
				t.Fatalf("CallTool: %v", err)
			}
			if res.IsError != tc.wantErr {
				t.Errorf("action %q: IsError=%v, want %v (%+v)", tc.action, res.IsError, tc.wantErr, res.Content)
			}
			assertWellFormedElicit(t, sent)
			// The user has to be told what they're agreeing to, and this descriptor's honest
			// answer is that it would examine nothing.
			for _, want := range []string{path, "examine nothing"} {
				if !strings.Contains(asked, want) {
					t.Errorf("prompt should contain %q, got %q", want, asked)
				}
			}
		})
	}
}

// An unreadable directory shouldn't stop the server starting; it should just find less.
func TestDiscoverySurvivesAnUnreadableDirectory(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "draugr.saga.yaml"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(root, "locked")
	if err := os.Mkdir(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	// Restore a mode the test framework can remove.
	t.Cleanup(func() { _ = os.Chmod(locked, 0o750) }) // #nosec G302 -- a directory needs the execute bit

	found, err := findSagas(root)
	if err != nil {
		t.Fatalf("discovery should not fail on an unreadable directory: %v", err)
	}
	if len(found) != 1 {
		t.Errorf("found %v, want the readable descriptor", found)
	}
}

// A descriptor that vanishes between discovery and a read is a read error, not a crash.
func TestReadingAVanishedDescriptorErrors(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "draugr.saga.yaml")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	sess := connect(t, Options{Registry: builtins.Registry(), Root: root})
	list, err := sess.ListResources(context.Background(), nil)
	if err != nil || len(list.Resources) != 1 {
		t.Fatalf("list = %+v, %v", list, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := sess.ReadResource(context.Background(),
		&mcp.ReadResourceParams{URI: list.Resources[0].URI}); err == nil {
		t.Error("want an error reading a file that's gone")
	}
}

func connectWith(t *testing.T, opts Options, copts *mcp.ClientOptions) *mcp.ClientSession {
	t.Helper()
	srv, err := NewServer(opts)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctx := context.Background()
	clientT, serverT := mcp.NewInMemoryTransports()
	if _, err := srv.Connect(ctx, serverT, nil); err != nil {
		t.Fatalf("server connect: %v", err)
	}
	sess, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, copts).
		Connect(ctx, clientT, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return sess
}

func TestCheckToolsIsAlwaysAvailable(t *testing.T) {
	// Diagnosing the machine is read-only, so it's offered regardless of the scan mode. An assistant
	// on a read-only server still needs to explain why a scan would fail.
	for _, mode := range []ScanMode{ScanOff, ScanEffects, ScanAsk, ScanAlways} {
		if !toolNames(t, Options{Registry: builtins.Registry(), Scan: mode, Root: t.TempDir()})["check_tools"] {
			t.Errorf("scan=%q: check_tools missing", mode)
		}
	}
}

// The point of the tool: name what's missing and what fixes it, without doing the fixing.
func TestCheckToolsReportsWhatIsMissing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "t.saga.yaml")
	if err := os.WriteFile(path, []byte(
		"project: app\nrelease:\n  version: \"1\"\ncomponents:\n  - name: c\n    repositories:\n"+
			"      - url: .\nconfig:\n  controllers:\n    sca:\n      enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// An empty PATH makes every scanner missing, which is the case worth getting right.
	t.Setenv("PATH", dir)

	_, out, err := checkToolsTool(builtins.Registry(), nil)(context.Background(), nil, CheckToolsInput{Path: path})
	if err != nil {
		t.Fatalf("check_tools: %v", err)
	}
	if out.Ready {
		t.Error("nothing is installed; ready should be false")
	}
	if len(out.Missing) == 0 {
		t.Fatal("want the missing tools named")
	}
	// The remedy has to be a command someone can run, not a description of one.
	if !strings.HasPrefix(out.Remedy, "draugr tools install ") {
		t.Errorf("remedy = %q, want a runnable command", out.Remedy)
	}
	// Scoped to the descriptor: a Saga enabling only sca shouldn't demand semgrep.
	for _, tool := range out.Tools {
		if tool.Name == "semgrep" {
			t.Errorf("sca-only Saga should not require semgrep: %+v", out.Tools)
		}
	}
	// It must say it won't install, or an assistant will try to make it.
	if !strings.Contains(out.Note, "will not install") {
		t.Errorf("note should say Draugr won't install for you: %q", out.Note)
	}
}

// A missing *optional* tool is not a problem and must not be reported as one.
func TestCheckToolsIgnoresOptionalTools(t *testing.T) {
	_, out, err := checkToolsTool(builtins.Registry(), nil)(context.Background(), nil, CheckToolsInput{})
	if err != nil {
		t.Fatalf("check_tools: %v", err)
	}
	for _, tool := range out.Tools {
		if tool.Optional && !tool.Installed {
			for _, m := range out.Missing {
				if m == tool.Name {
					t.Errorf("optional tool %q listed as missing", tool.Name)
				}
			}
		}
	}
}

func TestServerAdvertisesItsIcon(t *testing.T) {
	srv, err := NewServer(Options{Registry: builtins.Registry(), Root: t.TempDir()})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctx := context.Background()
	clientT, serverT := mcp.NewInMemoryTransports()
	if _, err := srv.Connect(ctx, serverT, nil); err != nil {
		t.Fatalf("server connect: %v", err)
	}
	sess, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).
		Connect(ctx, clientT, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer func() { _ = sess.Close() }()

	info := sess.InitializeResult().ServerInfo
	if len(info.Icons) != 1 {
		t.Fatalf("want exactly one icon, got %d", len(info.Icons))
	}
	icon := info.Icons[0]
	if icon.Source != iconURL {
		t.Errorf("icon source = %q, want %q", icon.Source, iconURL)
	}
	// A client is only required to render png and jpeg, so an svg-only icon would show up in
	// some clients and not others. Declaring the type keeps that decision explicit.
	if icon.MIMEType != "image/png" {
		t.Errorf("icon mime type = %q, want image/png", icon.MIMEType)
	}
	// Clients are told to check an icon is served from the same origin as the server. The
	// dev.draugr namespace authenticates against draugr.dev, so anywhere else fails that check.
	if !strings.HasPrefix(icon.Source, "https://draugr.dev/") {
		t.Errorf("icon must be served from draugr.dev over https, got %q", icon.Source)
	}
}

// assertWellFormedElicit checks the request we send, not only the reply we get back.
//
// The Go SDK's client allows a nil schema and returns early, so the in-memory transport these tests
// use accepts a request the protocol does not. And a handler that answers without reading the
// question cannot tell the difference. That gap shipped --scan=ask in a state where the approval
// never reached the user: the client rejected the request as malformed, and the mode was unusable
// from the documentation's first example.
func assertWellFormedElicit(t *testing.T, p *mcp.ElicitParams) {
	t.Helper()
	if p == nil {
		t.Fatal("no elicitation was sent")
	}
	if p.Mode != "form" {
		t.Errorf("mode = %q, want %q, inference is not something to rely on across clients", p.Mode, "form")
	}
	if p.RequestedSchema == nil {
		t.Fatal("requestedSchema is nil, it has no omitempty, so this reaches the client as " +
			"`\"requestedSchema\": null` and a spec-conformant client rejects the request")
	}
	// Round-trip it the way the wire does, so the assertion is about what is sent.
	raw, err := json.Marshal(p.RequestedSchema)
	if err != nil {
		t.Fatalf("marshal requestedSchema: %v", err)
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatalf("requestedSchema is not a JSON object: %v", err)
	}
	if schema["type"] != "object" {
		t.Errorf("requestedSchema.type = %v, want \"object\", the spec allows no other root", schema["type"])
	}
	if _, ok := schema["properties"]; !ok {
		t.Error("requestedSchema has no properties key; an empty object is how \"nothing to fill in\" is said")
	}
}

// The consent question is asked by returning it, not by blocking on it: protocol 2026-07-28
// forbids a server sending `elicitation/create` while it is serving a request. What must not
// change is that the failure of consent is never a scan.
func TestConsentAsksByReturningTheQuestion(t *testing.T) {
	t.Parallel()

	// Unanswered: the call ends with the question rather than a result.
	ask, err := consent(&mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{}}, "may I scan?", "")
	if err != nil {
		t.Fatalf("an unanswered call should return the question, not an error: %v", err)
	}
	if ask == nil {
		t.Fatal("no question was returned, so nothing would ever ask")
	}
	req, ok := ask.InputRequests[consentRequestID]
	if !ok {
		t.Fatalf("the question is not under the id the client echoes back: %v", ask.InputRequests)
	}
	elicit, ok := req.(*mcp.ElicitParams)
	if !ok {
		t.Fatalf("the question is a %T, which no client will render as a prompt", req)
	}
	if elicit.Message != "may I scan?" {
		t.Errorf("the description did not travel with the question: %q", elicit.Message)
	}
	// Not optional even though it asks for nothing: an absent schema serializes as null, and a
	// client holding to the spec rejects the request.
	if elicit.RequestedSchema == nil {
		t.Error("a null requestedSchema is rejected by a conforming client")
	}
	// Content alongside input requests is a server bug the SDK rejects outright.
	if len(ask.Content) != 0 {
		t.Errorf("a question must carry no content, got %d", len(ask.Content))
	}

	// Answered.
	for _, tc := range []struct {
		name    string
		answer  mcp.InputResponse
		wantErr string
	}{
		{"accepted", &mcp.ElicitResult{Action: "accept"}, ""},
		{"declined", &mcp.ElicitResult{Action: "decline"}, "declined"},
		{"canceled", &mcp.ElicitResult{Action: "cancel"}, "declined"},
		// An answer of a shape Draugr cannot read is not a yes. Treating it as one would turn a protocol
		// mismatch into an unapproved scan. A response of a shape Draugr has no meaning for: the client
		// answered a different question, or the protocol grew one this build predates. Any
		// non-elicitation response serves, and every one of them is deprecated, SEP-2577 retired roots
		// and sampling, so an elicitation is currently the only live kind. The deprecation is the reason
		// this type is here, not a reason to stop testing the case: an answer Draugr cannot read must
		// never be taken for a yes.
		//nolint:staticcheck // deliberately a deprecated response; the point is that it is not an *ElicitResult
		{"unreadable", &mcp.CreateMessageWithToolsResult{}, "does not understand"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res, err := consent(&mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{
				InputResponses: mcp.InputResponseMap{consentRequestID: tc.answer},
			}}, "may I scan?", "")
			switch {
			case tc.wantErr == "":
				if err != nil || res != nil {
					t.Errorf("an accepted scan should proceed, got res=%v err=%v", res, err)
				}
			case err == nil:
				t.Errorf("want a refusal containing %q, got res=%v", tc.wantErr, res)
			case !strings.Contains(err.Error(), tc.wantErr):
				t.Errorf("error = %q, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// TestSummarizeDoesNotHandBackAcceptedRisk is the whole point of suppression surviving into this
// layer. An excluded finding is a decision somebody recorded, with a reason and an owner; handed
// to an assistant as work, it becomes a proposal to undo that decision, and the reason never
// travels with it.
func TestSummarizeDoesNotHandBackAcceptedRisk(t *testing.T) {
	rep := sarif.Report{Results: []sarif.Result{
		{RuleID: "CVE-ACCEPTED", Level: sarif.LevelError, HasScore: true, Score: 9.8, Priority: "P1",
			Suppression: &sarif.Suppression{
				Kind: "external", Justification: "not reachable", Origin: sarif.OriginSaga,
			}},
		{RuleID: "CVE-LIVE", Level: sarif.LevelError, HasScore: true, Score: 9.8, Priority: "P1"},
	}}

	out := summarized(rep, "", 20)
	if out.Counts.Critical != 1 || out.Total != 1 {
		t.Errorf("a suppressed finding was counted as work: counts=%+v total=%d", out.Counts, out.Total)
	}
	if out.Returned != 1 || len(out.Findings) != 1 || out.Findings[0].RuleID != "CVE-LIVE" {
		t.Errorf("a suppressed finding was returned as work: %+v", out.Findings)
	}
	// Reported, not hidden: an assistant that cannot see a decision was made cannot tell an
	// accepted risk from one nobody has looked at.
	if out.Suppressed != 1 {
		t.Errorf("the accepted finding vanished entirely: suppressed=%d", out.Suppressed)
	}
}

// explainFixture builds a report carrying a rule with published remediation.
func explainFixture() sarif.Report {
	return sarif.Report{
		Tool: "draugr",
		Rules: map[string]sarif.Rule{
			"kube-bench/cis/4.3.1": {
				ShortDescription: "Ensure the kube-proxy metrics service is bound to localhost",
				FullDescription:  "Modify or remove any values which bind the metrics service to a non-localhost address.",
				HelpURI:          "https://www.cisecurity.org/benchmark/kubernetes",
			},
			"other/cis/4.3.1": {ShortDescription: "a different benchmark"},
		},
		Results: []sarif.Result{
			{RuleID: "kube-bench/cis/4.3.1", Location: sarif.Location{URI: "kubernetes/prod"}},
			{RuleID: "other/cis/4.3.1", Location: sarif.Location{URI: "kubernetes/prod"}},
		},
	}
}

// TestExplainReturnsTheRemediationTheScannerPublished is why this tool exists. Sending an assistant
// to a help URI is a network round trip for text already on disk, and for a benchmark that URI is a
// registration form in front of a PDF, which is not an answer at all.
func TestExplainReturnsTheRemediationTheScannerPublished(t *testing.T) {
	path := writeSARIF(t, explainFixture())

	_, out, err := ExplainRuleTool(context.Background(), nil,
		ExplainInput{RuleID: "kube-bench/cis/4.3.1", Path: path})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Remediation, "non-localhost address") {
		t.Errorf("the remediation did not come back: %+v", out)
	}
	if !strings.Contains(out.Description, "bound to localhost") {
		t.Errorf("the check was not described in full: %+v", out)
	}
	if len(out.FoundIn) != 1 || out.FoundIn[0] != "kubernetes/prod" {
		t.Errorf("where it fired did not come back: %+v", out.FoundIn)
	}
}

// TestExplainTakesTheIdSomebodyRetypes: callers use the part that identifies the check, not the
// namespace in front of it.
func TestExplainTakesTheIdSomebodyRetypes(t *testing.T) {
	rep := explainFixture()
	delete(rep.Rules, "other/cis/4.3.1")
	rep.Results = rep.Results[:1]

	_, out, err := ExplainRuleTool(context.Background(), nil,
		ExplainInput{RuleID: "4.3.1", Path: writeSARIF(t, rep)})
	if err != nil {
		t.Fatal(err)
	}
	if out.RuleID != "kube-bench/cis/4.3.1" {
		t.Errorf("a short id should resolve to its rule, got %q", out.RuleID)
	}
}

func TestExplainTakesTheNameARowPrints(t *testing.T) {
	rep := explainFixture()
	const id = "dockerfile.security.missing-user.missing-user"
	rep.Rules[id] = sarif.Rule{ShortDescription: "no USER"}
	rep.Results = append(rep.Results, sarif.Result{RuleID: id, Location: sarif.Location{URI: "Dockerfile"}})

	_, out, err := ExplainRuleTool(context.Background(), nil,
		ExplainInput{RuleID: "missing-user", Path: writeSARIF(t, rep)})
	if err != nil {
		t.Fatal(err)
	}
	if out.RuleID != id {
		t.Errorf("the name a row prints should resolve to its rule, got %q", out.RuleID)
	}
}

// TestExplainRefusesAnAmbiguousId. Picking one would explain a rule nobody asked about, and the
// caller would have no way to tell.
func TestExplainRefusesAnAmbiguousId(t *testing.T) {
	_, _, err := ExplainRuleTool(context.Background(), nil,
		ExplainInput{RuleID: "4.3.1", Path: writeSARIF(t, explainFixture())})
	if err == nil {
		t.Fatal("an ambiguous id should not silently pick one")
	}
	for _, want := range []string{"kube-bench/cis/4.3.1", "other/cis/4.3.1"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error should list what it could have meant: %v", err)
		}
	}
}

// TestExplainSaysWhenNoRemediationWasPublished, rather than returning an empty field an assistant
// reads as "no fix needed".
func TestExplainSaysWhenNoRemediationWasPublished(t *testing.T) {
	rep := sarif.Report{
		Rules:   map[string]sarif.Rule{"bare": {ShortDescription: "something is wrong"}},
		Results: []sarif.Result{{RuleID: "bare", Location: sarif.Location{URI: "x"}}},
	}
	_, out, err := ExplainRuleTool(context.Background(), nil,
		ExplainInput{RuleID: "bare", Path: writeSARIF(t, rep)})
	if err != nil {
		t.Fatal(err)
	}
	if out.Remediation != "" || out.Note == "" {
		t.Errorf("an absent remediation should be said rather than left blank: %+v", out)
	}
}

// TestFixListGroupsWhatOneChangeClears is the difference between a list of findings and a list of
// work: eight vulnerabilities in one library are one upgrade.
func TestFixListGroupsWhatOneChangeClears(t *testing.T) {
	pkg := &sarif.Package{Name: "jinja2", Version: "2.10", FixedVersion: "3.1.6", Ecosystem: "pip"}
	rep := sarif.Report{Results: []sarif.Result{
		{RuleID: "CVE-1", Priority: "P1", Level: sarif.LevelError, Package: pkg,
			Location: sarif.Location{URI: "app/requirements.txt"}},
		{RuleID: "CVE-2", Priority: "P2", Level: sarif.LevelError, Package: pkg,
			Location: sarif.Location{URI: "app/requirements.txt"}},
		{RuleID: "CVE-3", Priority: "P3", Level: sarif.LevelWarning,
			Location: sarif.Location{URI: "deploy/pod.yaml"}},
	}}

	_, out, err := FixListTool(context.Background(), nil, FixListInput{Path: writeSARIF(t, rep)})
	if err != nil {
		t.Fatal(err)
	}
	acts := allActions(out)
	if len(acts) != 2 {
		t.Fatalf("want one action per fix, got %d: %+v", len(acts), acts)
	}
	if acts[0].Clears != 2 {
		t.Errorf("the upgrade should clear both of its findings: %+v", acts[0])
	}
	// Ordered by the worst thing each clears, not by how many. A P1 outranks volume.
	if acts[0].Priority != "P1" {
		t.Errorf("actions should lead with the worst priority they clear: %+v", acts)
	}
	if out.Clears != 3 {
		t.Errorf("clears should total what the list resolves, got %d", out.Clears)
	}
	// What to do, without every finding under it; the counts answer the question.
	if up := acts[0]; up.Package != "jinja2" || up.From != "2.10" || up.ID == "" || len(up.Fingerprints) != 0 {
		t.Errorf("the upgrade should name its dependency and carry no findings: %+v", up)
	}
}

// TestFixListLeavesAcceptedRiskOut, for the same reason summarize_report does: proposing a
// suppressed finding as work proposes undoing a decision, without the reason behind it.
func TestFixListLeavesAcceptedRiskOut(t *testing.T) {
	rep := sarif.Report{Results: []sarif.Result{
		{RuleID: "CVE-ACCEPTED", Priority: "P1", Level: sarif.LevelError,
			Location: sarif.Location{URI: "a"},
			Suppression: &sarif.Suppression{
				Kind: "external", Justification: "not reachable", Origin: sarif.OriginSaga,
			}},
	}}
	_, out, err := FixListTool(context.Background(), nil, FixListInput{Path: writeSARIF(t, rep)})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Lists) != 0 {
		t.Errorf("an accepted finding was proposed as work: %+v", out.Lists)
	}
}

// writeSARIF puts a report on disk and returns its path.
func writeSARIF(t *testing.T, rep sarif.Report) string {
	t.Helper()
	data, err := rep.MarshalSARIF()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "results.sarif")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestFindingsCarryWhatItTakesToAct: an assistant that can say a finding is critical but not what
// to change has to guess a fix or send the reader to a search engine.
func TestFindingsCarryWhatItTakesToAct(t *testing.T) {
	rep := sarif.Report{
		Rules: map[string]sarif.Rule{"CVE-1": {
			ShortDescription: "jinja2 sandbox breakout",
			FullDescription:  "Upgrade to 3.1.6 or later.",
		}},
		Results: []sarif.Result{{
			RuleID: "CVE-1", Priority: "P1", Level: sarif.LevelWarning, HasScore: true, Score: 7.8,
			Component: "api", Message: "jinja2 sandbox breakout",
			Location: sarif.Location{URI: "app/requirements.txt", StartLine: 5},
			Package: &sarif.Package{
				Name: "jinja2", Version: "2.10", FixedVersion: "3.1.6",
				Ecosystem: "pip", PURL: "pkg:pypi/jinja2@2.10",
			},
		}},
	}
	out := summarized(rep, "", 20)
	if len(out.Findings) != 1 {
		t.Fatalf("want one finding, got %+v", out.Findings)
	}
	f := out.Findings[0]
	for name, got := range map[string]string{
		"remediation":  f.Remediation,
		"package":      f.Package,
		"fixedVersion": f.FixedVersion,
		"ecosystem":    f.Ecosystem,
		"component":    f.Component,
		"action":       f.Action,
	} {
		if got == "" {
			t.Errorf("%s did not travel with the finding: %+v", name, f)
		}
	}
	if f.FixedVersion != "3.1.6" || f.Action != string(sarif.RemediationUpgrade) {
		t.Errorf("the fix should be nameable from the finding alone: %+v", f)
	}
	// The band comes from the score, as everywhere else. Level says warning, the score says high.
	if f.Severity != string(sarif.SeverityHigh) {
		t.Errorf("severity should follow the score: %q", f.Severity)
	}
}

// TestRemediationIsNotTheFindingRepeated. A scanner that publishes no separate fix leaves the
// description in both fields; echoing it back as remediation reads like advice and is not.
func TestRemediationIsNotTheFindingRepeated(t *testing.T) {
	rep := sarif.Report{
		Rules:   map[string]sarif.Rule{"R": {ShortDescription: "same text", FullDescription: "same text"}},
		Results: []sarif.Result{{RuleID: "R", Level: sarif.LevelWarning, Message: "same text"}},
	}
	if got := summarized(rep, "", 20).Findings[0].Remediation; got != "" {
		t.Errorf("the finding was echoed back as its own fix: %q", got)
	}
	// And a rule the report never described has nothing to offer rather than something wrong.
	bare := sarif.Report{Results: []sarif.Result{{RuleID: "unknown", Level: sarif.LevelWarning}}}
	if got := summarized(bare, "", 20).Findings[0].Remediation; got != "" {
		t.Errorf("a rule with no entry should yield no remediation, got %q", got)
	}
}

// TestDiffAnswersWhetherTheChangeMadeItWorse. A project with inherited findings answers "what is
// wrong" identically before and after a change, which tells an assistant nothing about the change.
func TestDiffAnswersWhetherTheChangeMadeItWorse(t *testing.T) {
	shared := sarif.Result{RuleID: "CVE-OLD", Priority: "P2", Level: sarif.LevelWarning,
		Location: sarif.Location{URI: "app/requirements.txt", StartLine: 2}}
	gone := sarif.Result{RuleID: "CVE-FIXED", Priority: "P2", Level: sarif.LevelWarning,
		Location: sarif.Location{URI: "app/old.py", StartLine: 1}}
	added := sarif.Result{RuleID: "CVE-NEW", Priority: "P1", Level: sarif.LevelError,
		HasScore: true, Score: 9.1,
		Location: sarif.Location{URI: "app/new.py", StartLine: 3},
		Package:  &sarif.Package{Name: "flask", Version: "0.12.2", FixedVersion: "2.3.2"}}

	base := writeSARIF(t, sarif.Report{Results: []sarif.Result{shared, gone}})
	head := writeSARIF(t, sarif.Report{Results: []sarif.Result{shared, added}})

	_, out, err := DiffReportsTool(context.Background(), nil,
		DiffInput{BasePath: base, HeadPath: head, FailOnNew: "high"})
	if err != nil {
		t.Fatal(err)
	}
	if out.NewCount != 1 || out.FixedCount != 1 {
		t.Fatalf("want one new and one fixed, got %+v", out)
	}
	if len(out.New) != 1 || out.New[0].RuleID != "CVE-NEW" {
		t.Errorf("the introduced finding did not come back: %+v", out.New)
	}
	// The same detail a summary carries, so an assistant can act on a diff without a second call.
	if out.New[0].FixedVersion != "2.3.2" {
		t.Errorf("a new finding should say what fixes it: %+v", out.New[0])
	}
	// Fixed is named, not only counted: it is the half of a change worth saying out loud.
	if len(out.Fixed) != 1 || out.Fixed[0].RuleID != "CVE-FIXED" {
		t.Errorf("what the change resolved did not come back: %+v", out.Fixed)
	}
	if !fails(out) || out.GateApplied != "high" {
		t.Errorf("a new critical should trip a gate set to high: %+v", out)
	}
}

// fails and passes read a stated verdict. A missing one is neither, so a pass has to be said.
func fails(out DiffOutput) bool  { return out.WouldFail != nil && *out.WouldFail }
func passes(out DiffOutput) bool { return out.WouldFail != nil && !*out.WouldFail }

// TestDiffCountsAFindingThatChangedComponentAsMoved. Splitting a component reports every finding
// it held under a new one; an assistant told that is a change with nothing new or fixed, rather
// than a change that introduced the whole backlog.
func TestDiffCountsAFindingThatChangedComponentAsMoved(t *testing.T) {
	f := sarif.Result{RuleID: "CVE-1", Tool: "trivy", Priority: "P1", Level: sarif.LevelError,
		Repository: "repo", Location: sarif.Location{URI: "api/go.mod", StartLine: 3}}
	was, now := f, f
	was.Component, now.Component = "app", "api"

	_, out, err := DiffReportsTool(context.Background(), nil, DiffInput{
		BasePath:  writeSARIF(t, sarif.Report{Results: []sarif.Result{was}}),
		HeadPath:  writeSARIF(t, sarif.Report{Results: []sarif.Result{now}}),
		FailOnNew: "P1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.NewCount != 0 || out.FixedCount != 0 || out.MovedCount != 1 || !passes(out) {
		t.Errorf("want one moved finding and no gate failure, got %+v", out)
	}
}

// TestDiffCountsAFindingThatChangedBandAsReranked. Declaring a component's context moves bands and
// nothing else; an assistant told only new and fixed would report that the change did nothing.
func TestDiffCountsAFindingThatChangedBandAsReranked(t *testing.T) {
	f := sarif.Result{RuleID: "CVE-1", Tool: "trivy", Level: sarif.LevelError, Component: "worker",
		Repository: "repo", Location: sarif.Location{URI: "worker/package-lock.json", StartLine: 3}}
	g := f
	g.RuleID, g.Location.StartLine = "CVE-2", 9
	wasF, nowF, wasG, nowG := f, f, g, g
	wasF.Priority, nowF.Priority = "P1", "P3"
	wasG.Priority, nowG.Priority = "P4", "P1"

	_, out, err := DiffReportsTool(context.Background(), nil, DiffInput{
		BasePath:  writeSARIF(t, sarif.Report{Results: []sarif.Result{wasF, wasG}}),
		HeadPath:  writeSARIF(t, sarif.Report{Results: []sarif.Result{nowF, nowG}}),
		FailOnNew: "P1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.NewCount != 0 || out.FixedCount != 0 || out.RerankedCount != 2 || out.RaisedCount != 1 || !passes(out) {
		t.Errorf("want two reranked findings, one raised, and no gate failure, got %+v", out)
	}
}

// TestDiffNamesTheFileAKnownFlawWasAddedTo. The change introduces nothing and passes the gate, so an
// assistant given the new and fixed findings alone would say it did nothing. limit caps the list and
// not the count.
func TestDiffNamesTheFileAKnownFlawWasAddedTo(t *testing.T) {
	in := func(rule, file string) sarif.Result {
		return sarif.Result{RuleID: rule, Tool: "trivy", Level: sarif.LevelError, Component: "web", Priority: "P2",
			Repository: "repo", Location: sarif.Location{URI: file},
			Package: &sarif.Package{Name: "jquery", Version: "3.4.1", FixedVersion: "3.5.0"}}
	}
	// both is the flaw counted once, in the first file, with its copy in the second.
	both := func(rule, file, other string) []sarif.Result {
		counted, second := in(rule, file), in(rule, other)
		counted.Correlation = &sarif.Correlation{AlsoFoundBy: []sarif.Observation{{Tool: "trivy", RuleID: rule, Location: other}}}
		second.Correlation = &sarif.Correlation{CountedUnder: "trivy"}
		return []sarif.Result{counted, second}
	}
	const docs, app = "docs/package-lock.json", "package-lock.json"
	input := DiffInput{
		BasePath:  writeSARIF(t, sarif.Report{Results: []sarif.Result{in("CVE-1", docs), in("CVE-2", docs)}}),
		HeadPath:  writeSARIF(t, sarif.Report{Results: slices.Concat(both("CVE-1", docs, app), both("CVE-2", docs, app))}),
		FailOnNew: "P2",
	}
	for limit, listed := range map[int]int{0: 2, 1: 1} {
		input.Limit = limit
		_, out, err := DiffReportsTool(context.Background(), nil, input)
		if err != nil {
			t.Fatal(err)
		}
		if out.NewCount != 0 || !passes(out) || out.InMoreFilesCount != 2 || len(out.InMoreFiles) != listed {
			t.Fatalf("limit %d: want nothing new, a pass and %d of 2 in more files, got %+v", limit, listed, out)
		}
		m := out.InMoreFiles[0]
		if m.Finding.RuleID != "CVE-1" || m.Finding.Package != "jquery" ||
			!slices.Equal(m.AddedFiles, []string{app}) || !slices.Equal(m.BaseFiles, []string{docs}) {
			t.Errorf("limit %d: the finding and its files did not come back: %+v", limit, m)
		}
	}
}

// A package can be in hundreds of lockfiles, and an answer that named them all would fill the
// assistant's context. Each list stops at the limit, and its count says how many there are.
func TestDiffCutsTheFilesOfAFlawAtTheLimit(t *testing.T) {
	in := func(file string) sarif.Result {
		return sarif.Result{RuleID: "CVE-1", Tool: "trivy", Level: sarif.LevelError, Component: "web", Priority: "P2",
			Repository: "repo", Location: sarif.Location{URI: file}, Package: &sarif.Package{Name: "jquery", Version: "3.4.1"}}
	}
	held := func(n int) []sarif.Result {
		out := []sarif.Result{in("team-000/package-lock.json")}
		out[0].Correlation = &sarif.Correlation{}
		for i := 1; i < n; i++ {
			c := in(fmt.Sprintf("team-%03d/package-lock.json", i))
			c.Correlation = &sarif.Correlation{CountedUnder: "trivy"}
			out[0].Correlation.AlsoFoundBy = append(out[0].Correlation.AlsoFoundBy,
				sarif.Observation{Tool: "trivy", RuleID: "CVE-1", Location: c.Location.URI})
			out = append(out, c)
		}
		return out
	}
	_, out, err := DiffReportsTool(context.Background(), nil, DiffInput{Limit: 5,
		BasePath: writeSARIF(t, sarif.Report{Results: held(100)}), HeadPath: writeSARIF(t, sarif.Report{Results: held(300)})})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.InMoreFiles) != 1 {
		t.Fatalf("want the one flaw, got %+v", out.InMoreFiles)
	}
	m := out.InMoreFiles[0]
	if len(m.AddedFiles) != 5 || m.AddedFilesCount != 200 || len(m.BaseFiles) != 5 || m.BaseFilesCount != 100 {
		t.Errorf("want 5 of 200 added files and 5 of 100 base files, got %d of %d and %d of %d",
			len(m.AddedFiles), m.AddedFilesCount, len(m.BaseFiles), m.BaseFilesCount)
	}
}

// TestDiffGateAnswersTheQuestionCIWillAsk, rather than a different one: a change that introduces
// only a low finding does not fail a gate set to high, and saying otherwise trains people to
// ignore the answer.
func TestDiffGateAnswersTheQuestionCIWillAsk(t *testing.T) {
	base := writeSARIF(t, sarif.Report{})
	head := writeSARIF(t, sarif.Report{Results: []sarif.Result{
		{RuleID: "LOW-1", Priority: "P4", Level: sarif.LevelNote, Location: sarif.Location{URI: "a"}},
	}})

	_, out, err := DiffReportsTool(context.Background(), nil,
		DiffInput{BasePath: base, HeadPath: head, FailOnNew: "high"})
	if err != nil {
		t.Fatal(err)
	}
	if out.NewCount != 1 {
		t.Fatalf("the new finding should still be reported: %+v", out)
	}
	if !passes(out) {
		t.Error("a low finding tripped a gate set to high")
	}
}

// TestDiffRefusesAThresholdItCannotRank. An unrecognized band ranks below everything, so accepting
// one would answer "yes, this would fail" for any change at all.
func TestDiffRefusesAThresholdItCannotRank(t *testing.T) {
	empty := writeSARIF(t, sarif.Report{})
	_, _, err := DiffReportsTool(context.Background(), nil,
		DiffInput{BasePath: empty, HeadPath: empty, FailOnNew: "urgent"})
	if err == nil || !strings.Contains(err.Error(), "critical") {
		t.Errorf("want an error naming the bands, got: %v", err)
	}
}

// TestDiffNamesTheReportItCouldNotRead: "read: no such file" with two paths in play is a message
// that makes the caller guess which one.
func TestDiffNamesTheReportItCouldNotRead(t *testing.T) {
	ok := writeSARIF(t, sarif.Report{})
	missing := filepath.Join(t.TempDir(), "absent.sarif")
	_, _, err := DiffReportsTool(context.Background(), nil,
		DiffInput{BasePath: ok, HeadPath: missing})
	if err == nil || !strings.Contains(err.Error(), "absent.sarif") {
		t.Errorf("the error should name the path that failed, got: %v", err)
	}
}

// fakeSurveyor stands in for a live system, so the descriptor path is exercised without one.
type fakeSurveyor struct {
	name string
	frag saga.Fragment
	err  error
}

func (f fakeSurveyor) Info() plugin.SurveyorInfo {
	return plugin.SurveyorInfo{Name: f.name, Provides: []plugin.TargetKind{plugin.TargetImage}}
}

func (f fakeSurveyor) Survey(_ context.Context, _ plugin.SurveyScope) (saga.Fragment, error) {
	return f.frag, f.err
}

func surveyorRegistry(s plugin.Surveyor) *surveyor.Registry {
	reg := surveyor.NewRegistry()
	reg.Register(s)
	return reg
}

// TestSurveyReturnsADescriptorRatherThanWritingOne. A tool that writes a file has to ask first,
// and merging into an existing descriptor carries decisions belonging to whoever owns it.
func TestSurveyReturnsADescriptorRatherThanWritingOne(t *testing.T) {
	reg := surveyorRegistry(fakeSurveyor{name: "fake", frag: saga.Fragment{
		Components: []saga.Component{{Name: "prod", Images: []saga.Image{{Image: "nginx:1.27"}}}},
	}})

	_, out, err := SurveyTool(reg)(context.Background(), nil,
		SurveyInput{Surveys: []SurveyRequest{{Surveyor: "fake", Ref: "prod"}}, Name: "acme", Version: "2.0"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"acme", "2.0", "prod", "nginx:1.27"} {
		if !strings.Contains(out.Saga, want) {
			t.Errorf("the descriptor is missing %q:\n%s", want, out.Saga)
		}
	}
	if len(out.Components) != 1 || out.Components[0] != "prod" {
		t.Errorf("what was discovered should be nameable without parsing: %+v", out.Components)
	}
	// The discovered surface turns on the controls that can examine it.
	if len(out.Controls) == 0 {
		t.Errorf("images were discovered and no control was enabled: %+v", out)
	}
	// And it says plainly that nothing was written, so a caller does not assume a file appeared.
	if !strings.Contains(out.Note, "not written to disk") {
		t.Errorf("the note should say nothing was written: %q", out.Note)
	}
}

// TestSurveyedDescriptorValidates: handing back YAML that Draugr would reject makes the tool a
// source of work rather than a shortcut.
func TestSurveyedDescriptorValidates(t *testing.T) {
	reg := surveyorRegistry(fakeSurveyor{name: "fake", frag: saga.Fragment{
		Components: []saga.Component{{Name: "prod", Images: []saga.Image{{Image: "nginx:1.27"}}}},
	}})
	_, out, err := SurveyTool(reg)(context.Background(), nil,
		SurveyInput{Surveys: []SurveyRequest{{Surveyor: "fake", Ref: "prod"}}})
	if err != nil {
		t.Fatal(err)
	}
	_, v, err := ValidateSagaTool(context.Background(), nil, ValidateInput{Content: out.Saga})
	if err != nil {
		t.Fatal(err)
	}
	if !v.Valid {
		t.Errorf("the descriptor a survey returned does not validate: %s\n%s", v.Error, out.Saga)
	}
	// And an editor opening the file the assistant writes accepts it too.
	sagatest.EditorAccepts(t, []byte(out.Saga), false)
}

// TestSurveySaysWhatItCouldNotReach. A descriptor missing half a cluster looks exactly like one
// for a smaller cluster, and an assistant will present it as complete.
func TestSurveySaysWhatItCouldNotReach(t *testing.T) {
	reg := surveyorRegistry(fakeSurveyor{
		name: "reachable",
		frag: saga.Fragment{Components: []saga.Component{{Name: "reached",
			Images: []saga.Image{{Image: "nginx:1"}}}}},
	})
	reg.Register(fakeSurveyor{name: "forbidden", err: errors.New("namespace staging: forbidden")})

	_, out, err := SurveyTool(reg)(context.Background(), nil, SurveyInput{Surveys: []SurveyRequest{
		{Surveyor: "reachable"}, {Surveyor: "forbidden"},
	}})
	if err != nil {
		t.Fatalf("a partial survey is still worth returning: %v", err)
	}
	if !strings.Contains(out.Warning, "forbidden") {
		t.Errorf("what could not be reached should be named: %+v", out)
	}
}

// TestSurveyFailsWhenItFoundNothing, rather than returning an empty descriptor that reads as an
// application with no surface.
func TestSurveyFailsWhenItFoundNothing(t *testing.T) {
	reg := surveyorRegistry(fakeSurveyor{name: "fake", err: errors.New("no such cluster")})
	if _, _, err := SurveyTool(reg)(context.Background(), nil, SurveyInput{Surveys: []SurveyRequest{{Surveyor: "fake"}}}); err == nil {
		t.Fatal("a survey that reached nothing should be an error")
	}
}

// TestSurveyNeedsASurveyorThatExists rather than silently running none.
func TestSurveyNeedsASurveyorThatExists(t *testing.T) {
	reg := surveyorRegistry(fakeSurveyor{name: "fake"})
	if _, _, err := SurveyTool(reg)(context.Background(), nil, SurveyInput{}); err == nil {
		t.Error("an empty surveyor name should be an error")
	}
	if _, _, err := SurveyTool(reg)(context.Background(), nil, SurveyInput{Surveys: []SurveyRequest{{Surveyor: "nope"}}}); err == nil {
		t.Error("an unknown surveyor should be an error")
	}
}

// TestListSurveyorsComesFromTheRegistry, so a surveyor added to Draugr is reachable without
// anyone remembering to name it in a second place.
func TestListSurveyorsComesFromTheRegistry(t *testing.T) {
	_, out, err := ListSurveyorsTool(builtins.SurveyorRegistry())(context.Background(), nil, struct{}{})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Surveyors) != len(builtins.SurveyorRegistry().Names()) {
		t.Errorf("the listing and the registry disagree: %+v", out.Surveyors)
	}
	if out.Hint == "" {
		t.Error("the listing should say these read live systems with real credentials")
	}
}

// servedTools lists what a client would actually see, by asking the server rather than reading
// the code that builds it.
func servedTools(t *testing.T, opts Options) []string {
	t.Helper()
	s, err := NewServer(opts)
	if err != nil {
		t.Fatal(err)
	}
	ct, st := mcp.NewInMemoryTransports()
	if _, err := s.Connect(context.Background(), st, nil); err != nil {
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	sess, err := client.Connect(context.Background(), ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()

	res, err := sess.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(res.Tools))
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
	}
	sort.Strings(names)
	return names
}

// TestEveryToolIsActuallyServed is the test the others could not be.
//
// Every tool here has a unit test that calls its handler directly, and a handler nothing
// registers passes all of them: the function works, and no client can reach it. What a client
// sees is the list the server returns, so that is what this asserts.
func TestEveryToolIsActuallyServed(t *testing.T) {
	got := servedTools(t, Options{
		Registry:  builtins.Registry(),
		Surveyors: builtins.SurveyorRegistry(),
		Scan:      ScanAlways,
		Root:      t.TempDir(),
	})
	want := []string{
		"check_tools", "diff_reports", "explain_rule", "feeds_status", "fix_list", "get_saga_schema",
		"list_controls", "list_surveyors", "propose_saga", "scan", "summarize_report", "survey", "validate_saga",
	}
	if !slices.Equal(got, want) {
		t.Errorf("the served tools are not the intended surface:\ngot  %v\nwant %v", got, want)
	}
}

// TestScanIsNotServedUnlessAllowed: the one default that must never happen by accident.
func TestScanIsNotServedUnlessAllowed(t *testing.T) {
	got := servedTools(t, Options{
		Registry:  builtins.Registry(),
		Surveyors: builtins.SurveyorRegistry(),
		Root:      t.TempDir(),
	})
	if slices.Contains(got, "scan") {
		t.Errorf("scan was served without being enabled: %v", got)
	}
}

// TestSurveyIsNotServedWithoutSurveyors, so an embedder that withholds the registry withholds
// the reach into a cluster or a forge that comes with it.
func TestSurveyIsNotServedWithoutSurveyors(t *testing.T) {
	got := servedTools(t, Options{Registry: builtins.Registry(), Root: t.TempDir()})
	for _, name := range []string{"survey", "list_surveyors"} {
		if slices.Contains(got, name) {
			t.Errorf("%s was served with no surveyor registry: %v", name, got)
		}
	}
}

// Two components, and a file two controls missed: named once per component with both controls,
// and the same path in the other component kept apart. A file one scanner of a control missed and
// another read is not unread, as in the console's caveats.
func TestUnreadFilesNamesEachFileOncePerComponent(t *testing.T) {
	lock := engine.UnreadInput{Repository: "https://example.com/api", Path: "pyproject.toml", Reason: "no lockfile"}
	got := unreadFiles([]engine.InputCoverage{
		{Component: "api", Control: "licenses", Read: 1, Unread: []engine.UnreadInput{lock}},
		{Component: "api", Control: "sca", Read: 1, Unread: []engine.UnreadInput{lock}},
		{Component: "worker", Control: "sca", Read: 2, Unread: []engine.UnreadInput{lock}},
		{Component: "web", Control: "sca", Read: 1},
		{Component: "android", Control: "sca", Read: 2, Missed: []engine.MissedInput{{Repository: "https://example.com/app",
			Path: "buildscript-gradle.lockfile", Scanner: "grype-fs", Reason: "no packages read"}}},
	})
	want := []UnreadFile{
		{Component: "api", Repository: lock.Repository, Path: "pyproject.toml", Reason: "no lockfile", Controls: []string{"licenses", "sca"}},
		{Component: "worker", Repository: lock.Repository, Path: "pyproject.toml", Reason: "no lockfile", Controls: []string{"sca"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("unreadFiles =\n%+v\nwant\n%+v", got, want)
	}
}

// Effects mode promises a prompt only for some scans, so its instructions must say which.
func TestInstructionsDescribeEffectsMode(t *testing.T) {
	got := instructions(ScanEffects)
	for _, want := range []string{"without asking", "live host", "off this machine"} {
		if !strings.Contains(got, want) {
			t.Errorf("effects instructions should contain %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "not enabled") {
		t.Errorf("effects mode has a scan tool:\n%s", got)
	}
}

// TestFixListNarrowsToOneKindOfWork: asked for the code list, fix_list returns only what changes
// the code, with totals counted over that list, so an assistant answering "what should a developer
// change first" is not handed an upgrade that outranks every code fix on volume.
func TestFixListNarrowsToOneKindOfWork(t *testing.T) {
	pkg := &sarif.Package{Name: "jinja2", Version: "2.10", FixedVersion: "3.1.6", Ecosystem: "pip"}
	rep := sarif.Report{Results: []sarif.Result{
		{RuleID: "CVE-1", Priority: "P1", Level: sarif.LevelError, Package: pkg, Control: "sca",
			Location: sarif.Location{URI: "app/requirements.txt"}},
		{RuleID: "CVE-2", Priority: "P1", Level: sarif.LevelError, Package: pkg, Control: "sca",
			Location: sarif.Location{URI: "app/requirements.txt"}},
		{RuleID: "B602", Priority: "P1", Level: sarif.LevelError, Control: "sast",
			Location: sarif.Location{URI: "app/app.py", StartLine: 23}},
		{RuleID: "DS-0002", Priority: "P2", Level: sarif.LevelError, Control: "iac",
			Location: sarif.Location{URI: "app/Dockerfile", StartLine: 1}},
	}}
	path := writeSARIF(t, rep)

	_, all, err := FixListTool(context.Background(), nil, FixListInput{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	_, code, err := FixListTool(context.Background(), nil, FixListInput{Path: path, Kind: "code"})
	if err != nil {
		t.Fatal(err)
	}
	if len(code.Lists) != 1 || len(code.Lists[0].Actions) != 1 || code.Lists[0].Kind != skald.KindCode ||
		code.Lists[0].Actions[0].Kind != skald.KindCode {
		t.Fatalf("want the code list with its one action, got %+v", code.Lists)
	}
	if code.TotalActions != 1 || code.TotalClears != 1 {
		t.Errorf("totals should count the list asked for, got %d actions clearing %d", code.TotalActions, code.TotalClears)
	}
	if all.TotalActions != 3 {
		t.Errorf("without a kind every action is returned, got %d", all.TotalActions)
	}
}

// TestFixListRefusesAKindItHasNoListFor: a misspelled kind is an error naming the ones that exist,
// rather than an empty list that reads as nothing to do.
func TestFixListRefusesAKindItHasNoListFor(t *testing.T) {
	path := writeSARIF(t, sarif.Report{})
	_, _, err := FixListTool(context.Background(), nil, FixListInput{Path: path, Kind: "codes"})
	if err == nil || !strings.Contains(err.Error(), "bump, code, infrastructure, credential, wait, decide") {
		t.Fatalf("want an error naming every kind, got %v", err)
	}
}

// A control that is on with its scanner off is in the same list, so an assistant told the verdict is
// told what it leaves out.
func TestScanToolNamesAControlWithItsScannerOff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "off.saga.yaml")
	if err := os.WriteFile(path, []byte("project: app\nconfig:\n  controls:\n    images: {enabled: true, trivy: {enabled: false}}\n"+
		"components:\n  - name: api\n    images: [{image: \"registry.example.com/api:1.0\"}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, out, err := scanTool(builtins.Registry(), ScanAlways, nil)(context.Background(), nil, ScanInput{Path: path})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if want := []string{"api: images: no scanner on · trivy off"}; !slices.Equal(out.Uncovered, want) {
		t.Errorf("uncovered = %q, want %q", out.Uncovered, want)
	}
}
