package scanners

import (
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// writeAccessSetting is where a descriptor sets how a shell-injection finding whose values only
// people with write access set is ranked: `lower`, the default, or `report`, which keeps its band.
const writeAccessSetting = "config.controls.sast.semgrep.writeAccessInputs"

// writeAccessReport is the writeAccessSetting value that keeps every finding at its band.
const writeAccessReport = "report"

// writeAccessCallerDepth is how many workflows deep the callers of a reusable workflow are read.
// A chain of callers longer than this keeps the finding at its band.
const writeAccessCallerDepth = 4

// shellInjectionRule reports whether ruleID is Semgrep's GitHub Actions run-shell-injection rule,
// under any prefix Semgrep gave it.
func shellInjectionRule(ruleID string) bool {
	return strings.HasSuffix(ruleID, "run-shell-injection")
}

// expressionPattern is a `${{ … }}` expression, with what is between the braces.
var expressionPattern = regexp.MustCompile(`(?s)\$\{\{(.*?)\}\}`)

// inputExpression is an input of the workflow, as `inputs.<name>` or `github.event.inputs.<name>`.
var inputExpression = regexp.MustCompile(`^(?:github\.event\.)?inputs\.([A-Za-z_][A-Za-z0-9_-]*)$`)

// dispatchPattern is a command or call that dispatches a workflow from inside one: the GitHub CLI's
// `gh workflow run`, the Octokit method actions/github-script exposes, and the REST endpoints for a
// workflow dispatch and a repository dispatch, both of which end in `/dispatches`.
var dispatchPattern = regexp.MustCompile(`gh\s+workflow\s+run|createWorkflowDispatch|/dispatches`)

// markWriteAccess reads, for each Semgrep run-shell-injection finding in a workflow under dir, the
// step it is on, and marks it sarif.AsideWriteAccess where only people with write access to the
// repository set every value the step inserts into its script. The ranking then holds it at P4.
//
// A value qualifies where it is the event's name or the kind of ref, which GitHub sets from a
// fixed list, or an input of the workflow that only such people choose: the workflow is dispatched
// by hand, which needs write access, or it is a reusable workflow every caller in the repository
// passes such a value, in a repository whose workflows show that no run somebody else can start is
// able to dispatch one: see outsiderDispatch. Nothing is marked in a repository one of whose workflows dispatches
// workflows, because GitHub runs a dispatched workflow even when the GITHUB_TOKEN of a run a pull
// request started sends the dispatch, with inputs that run chose.
//
// Every other finding of the rule keeps its band, and Result.WriteAccess records why: another
// value, a workflow Draugr cannot read, a caller it cannot account for, or the setting.
func markWriteAccess(dir string, results []sarif.Result, cfg plugin.Config) {
	if dir == "" {
		return
	}
	setting, _ := cfg["writeAccessInputs"].(string)
	var repo *workflowRepo
	for i := range results {
		r := &results[i]
		if !shellInjectionRule(r.RuleID) {
			continue
		}
		if setting == writeAccessReport {
			r.WriteAccess = &sarif.WriteAccess{NotLowered: writeAccessSetting + " is " + writeAccessReport}
			continue
		}
		if repo == nil {
			repo = &workflowRepo{dir: dir, docs: map[string]*workflowDoc{}}
		}
		values, why := repo.read(repoRelPath(dir, r.Location.URI), r.Location.StartLine)
		if why != "" {
			r.WriteAccess = &sarif.WriteAccess{NotLowered: why}
			continue
		}
		r.Aside = sarif.AsideWriteAccess
		r.WriteAccess = &sarif.WriteAccess{Values: values}
	}
}

// workflowRepo is the workflows of one repository's checkout, each read once.
type workflowRepo struct {
	dir  string
	docs map[string]*workflowDoc
	// listed says files holds the workflows, or listErr why they could not be listed.
	listed  bool
	files   []string
	listErr bool
	// dispatcher is the workflow that dispatches workflows, "" for none, once dispatchRead is set.
	dispatchRead bool
	dispatcher   string
	// outsider is the workflow run somebody without write access can start that may dispatch a
	// workflow, and why, "" for none, once outsiderRead is set.
	outsiderRead bool
	outsider     string
}

// workflowDoc is one workflow file as read: its text, and its YAML where it parses.
type workflowDoc struct {
	text string
	root *yaml.Node
	// nodes is every node of the document, in the order they are written.
	nodes []*yaml.Node
	// why is the reason the workflow cannot be read, "" where it parsed.
	why string
}

// workflowCaller is a job in a workflow that calls a reusable workflow.
type workflowCaller struct {
	file string
	job  *yaml.Node
}

// workflow is the workflow at uri, a path relative to the checkout, read once.
func (w *workflowRepo) workflow(uri string) *workflowDoc {
	if doc, ok := w.docs[uri]; ok {
		return doc
	}
	doc := &workflowDoc{}
	w.docs[uri] = doc
	raw, err := os.ReadFile(filepath.Join(w.dir, filepath.FromSlash(uri))) // #nosec G304 -- a workflow inside the checkout
	if err != nil {
		doc.why = uri + " cannot be read"
		return doc
	}
	doc.text = string(raw)
	var node yaml.Node
	if yaml.Unmarshal(raw, &node) != nil || node.Kind != yaml.DocumentNode || len(node.Content) == 0 ||
		node.Content[0].Kind != yaml.MappingNode {
		doc.why = uri + " does not parse as a workflow"
		return doc
	}
	doc.root = node.Content[0]
	doc.nodes = allNodes(doc.root, nil)
	return doc
}

// allNodes appends n and every node under it to out, in the order they are written. An alias is
// listed and not followed.
func allNodes(n *yaml.Node, out []*yaml.Node) []*yaml.Node {
	out = append(out, n)
	for _, c := range n.Content {
		out = allNodes(c, out)
	}
	return out
}

// workflows lists the workflow files GitHub reads, as paths relative to the checkout, or false
// where the directory cannot be read.
func (w *workflowRepo) workflows() ([]string, bool) {
	if !w.listed {
		w.listed = true
		entries, err := os.ReadDir(filepath.Join(w.dir, filepath.FromSlash(workflowsDir)))
		w.listErr = err != nil
		for _, e := range entries {
			if !e.IsDir() && workflowFile(e.Name()) {
				w.files = append(w.files, workflowsDir+"/"+e.Name())
			}
		}
	}
	return w.files, !w.listErr
}

// workflowFile reports whether name is a file GitHub reads as a workflow, by its extension.
func workflowFile(name string) bool {
	return strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml")
}

// read is the values the step on line of the workflow at uri inserts, where only people with write
// access set each of them, or why the finding keeps its band.
func (w *workflowRepo) read(uri string, line int) ([]string, string) {
	uri = path.Clean(uri)
	if !insideCheckout(uri) || path.Dir(uri) != workflowsDir || !workflowFile(uri) {
		return nil, "the file is not a workflow in " + workflowsDir
	}
	doc := w.workflow(uri)
	if doc.why != "" {
		return nil, doc.why
	}
	run := runAt(doc, line)
	if run == nil {
		return nil, "the flagged line is not in a step's run: block"
	}
	exprs := expressions(run.Value)
	if len(exprs) == 0 {
		return nil, "the step's run: block inserts no ${{ }} expression"
	}
	var inputs []string
	for _, e := range exprs {
		names, ok := writeAccessValue(e)
		if !ok {
			return nil, "the step inserts " + e
		}
		for _, name := range names {
			if !slices.Contains(inputs, name) {
				inputs = append(inputs, name)
			}
		}
	}
	if why := w.dispatches(); why != "" {
		return nil, why
	}
	if len(inputs) > 0 {
		if why := w.outsiderDispatch(); why != "" {
			return nil, why
		}
		if why := w.inputsSet(uri, inputs, 0, map[string]bool{}); why != "" {
			return nil, why
		}
	}
	return exprs, ""
}

// dispatches is why no finding in the repository is lowered where one of its workflows dispatches
// workflows, or "" where none does.
func (w *workflowRepo) dispatches() string {
	if !w.dispatchRead {
		w.dispatchRead = true
		files, ok := w.workflows()
		if !ok {
			w.dispatcher = "the workflows in " + workflowsDir + " cannot be listed"
			return w.dispatcher
		}
		for _, f := range files {
			doc := w.workflow(f)
			triggers, _ := triggersOf(doc.root)
			// A workflow that does not parse is read by its text alone, so a trigger in it still counts.
			if dispatchPattern.MatchString(doc.text) || triggers["repository_dispatch"] ||
				(doc.root == nil && strings.Contains(doc.text, "repository_dispatch")) {
				w.dispatcher = "a workflow in this repository dispatches workflows: " + f
				break
			}
		}
	}
	return w.dispatcher
}

// insiderEvents are the events that only somebody with write access starts a run on. GitHub's pages,
// read on 2027-01-01, are the source where one is named:
//
//   - push, create, delete, merge_group, workflow_dispatch and release each take write access; the
//     last two are in "Manually running a workflow" and "Repository roles for an organization"
//   - schedule is started by GitHub, from the default branch
//   - workflow_call runs within its caller's run, with the token and the secrets the caller gives it
//
// pull_request is left out. "The GITHUB_TOKEN has read-only permissions in pull requests from forked
// repositories" says nothing of one from a branch of this repository, which a member of its
// organization may open and somebody with the triage role may label, without write access.
//
// An event missing here is held to mayDispatch, so one GitHub adds later is too.
var insiderEvents = map[string]bool{
	"push": true, "create": true, "delete": true, "release": true, "merge_group": true,
	"workflow_dispatch": true, "schedule": true, "workflow_call": true,
}

// outsiderDispatch is "" where the workflows show that no run somebody without write access can
// start is able to dispatch a workflow, and so to choose its inputs, or otherwise the first that may.
//
// Dispatching one takes a token with `actions: write`. A run on an event outside insiderEvents may
// hold one unless each of its jobs is given permissions without it, and no secret, which may be a
// token of its own. The commands a run starts are not searched for a dispatch: one may be in a
// script, a tool or another repository's action, and not finding it would not show there is none.
func (w *workflowRepo) outsiderDispatch() string {
	if !w.outsiderRead {
		w.outsiderRead = true
		w.outsider = w.findOutsiderDispatch()
	}
	return w.outsider
}

func (w *workflowRepo) findOutsiderDispatch() string {
	files, ok := w.workflows()
	if !ok {
		return "the workflows in " + workflowsDir + " cannot be listed"
	}
	for _, f := range files {
		doc := w.workflow(f)
		if doc.why != "" {
			return "a workflow in this repository does not parse: " + f
		}
		triggers, ok := triggersOf(doc.root)
		if !ok {
			return f + " has no on: triggers Draugr can read"
		}
		for _, event := range slices.Sorted(maps.Keys(triggers)) {
			if insiderEvents[event] {
				continue
			}
			if why := mayDispatch(doc); why != "" {
				return "people without write access can start " + f + " through " + event + ", and " + why
			}
		}
	}
	return ""
}

// ownToken is a read of the GITHUB_TOKEN from the secrets, which the job's permissions limit.
var ownToken = regexp.MustCompile(`secrets\.github_token\b`)

// mayDispatch is why a run of the workflow may reach a token that dispatches workflows, or "" where
// its file shows that it does not. A workflow it calls gets no more than it holds: "the GITHUB_TOKEN
// permissions passed from the caller workflow can be only downgraded", and "the caller workflow must
// still pass the secret", an environment's included.
//
// Every key and value is searched for the secrets as parsed, so neither an escape nor the case of a
// context's name hides one.
func mayDispatch(doc *workflowDoc) string {
	for _, n := range doc.nodes {
		if n.Kind != yaml.ScalarNode {
			continue
		}
		switch v := strings.ToLower(n.Value); {
		case strings.Contains(ownToken.ReplaceAllString(v, ""), "secrets"):
			return "it reads a secret, which may be a token that dispatches workflows"
		case v == "cache-mode":
			// "Explicitly declaring cache-mode: write or cache-mode: write-only on low-trust triggers can
			// bypass the secure default read-only cache restriction": what it saves, a run with a writable
			// token may restore.
			return "it sets cache-mode, which may let it write a cache other runs restore"
		case v == "<<":
			return "it merges one mapping into another, which Draugr does not follow"
		}
	}
	jobs := mapValue(doc.root, "jobs")
	if jobs == nil || jobs.Kind != yaml.MappingNode || len(jobs.Content) == 0 {
		return "it has no jobs Draugr can read"
	}
	for i := 1; i < len(jobs.Content); i += 2 {
		permissions := mapValue(resolve(jobs.Content[i]), "permissions")
		if permissions == nil {
			permissions = mapValue(doc.root, "permissions")
		}
		if why := permissionsDispatch(permissions); why != "" {
			return "its job " + resolve(jobs.Content[i-1]).Value + " " + why
		}
	}
	return ""
}

// harmlessScopes are the permissions that give a token no way to dispatch a workflow, whatever their
// access. `actions` does, and `id-token` can be traded outside GitHub for a credential nothing in the
// file names. A scope missing here keeps the band unless it is read or none.
var harmlessScopes = map[string]bool{
	"artifact-metadata": true, "attestations": true, "checks": true, "code-quality": true, "contents": true,
	"copilot-requests": true, "deployments": true, "discussions": true, "issues": true, "models": true,
	"packages": true, "pages": true, "pull-requests": true, "repository-projects": true,
	"security-events": true, "statuses": true, "vulnerability-alerts": true,
}

// permissionsDispatch is why a job given permissions may dispatch a workflow, or "" where it may not.
// "If you specify the access for any of these permissions, all of those that are not specified are
// set to none", so a mapping that leaves `actions` out denies it.
func permissionsDispatch(permissions *yaml.Node) string {
	switch {
	case permissions == nil:
		return "sets no permissions, so its token may have actions: write"
	case permissions.Kind == yaml.ScalarNode && permissions.Value == "read-all":
		return ""
	case permissions.Kind != yaml.MappingNode:
		return "sets permissions that may include actions: write"
	}
	for i := 0; i+1 < len(permissions.Content); i += 2 {
		name, access := resolve(permissions.Content[i]).Value, resolve(permissions.Content[i+1]).Value
		if access != "read" && access != "none" && !harmlessScopes[strings.ToLower(name)] {
			return "has " + name + ": " + access
		}
	}
	return ""
}

// inputsSet is "" where only people with write access set each of the inputs names of the
// workflow at uri, and otherwise why the finding keeps its band. depth is how many callers deep
// uri is from the workflow the finding is in, and visiting the reusable workflows being read.
//
// An input is set by whoever starts the workflow. A workflow dispatched by hand takes its inputs
// from someone with write access, and an event that is neither a dispatch nor a call carries none,
// so only workflow_call needs reading further: by every caller in the repository.
func (w *workflowRepo) inputsSet(uri string, names []string, depth int, visiting map[string]bool) string {
	doc := w.workflow(uri)
	triggers, ok := triggersOf(doc.root)
	if !ok {
		return uri + " has no on: triggers Draugr can read"
	}
	if !triggers["workflow_call"] {
		return ""
	}
	if visiting[uri] {
		return "the workflows that call " + uri + " call each other in a cycle"
	}
	callers, why := w.callersOf(uri)
	if why != "" {
		return why
	}
	if len(callers) == 0 {
		return "nothing in this repository calls " + uri + ", and workflow_call takes its inputs from its caller"
	}
	visiting[uri] = true
	defer delete(visiting, uri)
	for _, c := range callers {
		next, why := passed(doc.root, c, names)
		if why != "" {
			return why
		}
		if len(next) == 0 {
			continue
		}
		if depth+1 > writeAccessCallerDepth {
			return "the callers of " + uri + " nest more than " + strconv.Itoa(writeAccessCallerDepth) + " workflows deep"
		}
		if why := w.inputsSet(c.file, next, depth+1, visiting); why != "" {
			return why
		}
	}
	return ""
}

// passed is the inputs of the caller's workflow that the caller c passes for names, the inputs of
// the reusable workflow called whose root is called, or why a value it passes, or the default it
// leaves one to, is one people without write access may set.
func passed(called *yaml.Node, c workflowCaller, names []string) ([]string, string) {
	with := mapValue(c.job, "with")
	if with != nil && with.Kind != yaml.MappingNode {
		return nil, "a caller passes a value Draugr cannot read (" + c.file + ")"
	}
	var next []string
	for _, name := range names {
		v := mapValueFold(with, name)
		if v == nil {
			for _, e := range expressions(inputDefault(called, name)) {
				if names, ok := writeAccessValue(e); !ok || len(names) > 0 {
					return nil, "a caller leaves inputs." + name + " to its default, which inserts " + e + " (" + c.file + ")"
				}
			}
			continue
		}
		if v.Kind != yaml.ScalarNode {
			return nil, "a caller passes a value Draugr cannot read (" + c.file + ")"
		}
		for _, e := range expressions(v.Value) {
			names, ok := writeAccessValue(e)
			if !ok {
				return nil, "a caller passes " + e + " (" + c.file + ")"
			}
			for _, input := range names {
				if !slices.Contains(next, input) {
					next = append(next, input)
				}
			}
		}
	}
	return next, ""
}

// callersOf is every job in the repository's workflows that calls the reusable workflow at uri, or
// why the callers cannot be known: a workflow that does not parse, or one that calls a workflow of
// the same name in another repository, which may be this one.
func (w *workflowRepo) callersOf(uri string) ([]workflowCaller, string) {
	files, ok := w.workflows()
	if !ok {
		return nil, "the workflows in " + workflowsDir + " cannot be listed"
	}
	var out []workflowCaller
	for _, f := range files {
		doc := w.workflow(f)
		if doc.why != "" {
			return nil, "a workflow in this repository does not parse: " + f
		}
		jobs := mapValue(doc.root, "jobs")
		if jobs == nil || jobs.Kind != yaml.MappingNode {
			continue
		}
		for i := 1; i < len(jobs.Content); i += 2 {
			job := resolve(jobs.Content[i])
			uses := mapValue(job, "uses")
			if uses == nil || uses.Kind != yaml.ScalarNode {
				continue
			}
			if localAction(uses.Value) == uri {
				out = append(out, workflowCaller{file: f, job: job})
				continue
			}
			if remote, _, _ := strings.Cut(uses.Value, "@"); localAction(uses.Value) == "" &&
				strings.HasSuffix(remote, "/"+workflowsDir+"/"+path.Base(uri)) {
				return nil, "a workflow calls another repository's workflow named " + path.Base(uri) +
					", which may be this one (" + f + ")"
			}
		}
	}
	return out, ""
}

// runAt is the run: value of the step whose run: block holds line, from its key to the next node
// of the document, or nil where no step's run: block holds it.
func runAt(doc *workflowDoc, line int) *yaml.Node {
	jobs := mapValue(doc.root, "jobs")
	if jobs == nil || jobs.Kind != yaml.MappingNode {
		return nil
	}
	for i := 1; i < len(jobs.Content); i += 2 {
		steps := mapValue(resolve(jobs.Content[i]), "steps")
		if steps == nil || steps.Kind != yaml.SequenceNode {
			continue
		}
		for _, step := range steps.Content {
			key, value := mapEntry(resolve(step), "run")
			if key == nil || value.Kind != yaml.ScalarNode || line < key.Line {
				continue
			}
			if line < nextLine(doc, key, value) {
				return value
			}
		}
	}
	return nil
}

// nextLine is the line of the first node of the document written after the run: key, the value
// left out, where the block the key opens ends. The line after the file's last where none follows.
func nextLine(doc *workflowDoc, key, value *yaml.Node) int {
	end := strings.Count(doc.text, "\n") + 1
	if !strings.HasSuffix(doc.text, "\n") {
		end++
	}
	for _, n := range doc.nodes {
		if n != value && n.Line > key.Line && n.Line < end {
			end = n.Line
		}
	}
	return end
}

// expressions is every `${{ … }}` expression in s, trimmed, each once, in the order s first holds
// it.
func expressions(s string) []string {
	var out []string
	for _, m := range expressionPattern.FindAllStringSubmatch(s, -1) {
		if e := strings.TrimSpace(m[1]); !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	return out
}

// writeAccessValue reports whether only people with write access set the value of the expression
// e, and the inputs of the workflow it reads, each once. The event's name and the kind of ref are
// set by GitHub from a fixed list; an input is set by whoever starts the workflow, which inputsSet
// reads. Such values may be joined with || and &&, in parentheses, to literals the workflow's author
// wrote: GitHub's || and && return one of their operands, so the step can insert only one of them.
// Any other operator, a function, a comparison or an index keeps the band, as does an expression
// that does not parse.
//
// GitHub's expressions page lists || and && as "Or" and "And" and does not say what they return.
// This rule rests on the runner's evaluator instead, which runs a step's expressions:
// src/Sdk/Expressions/Sdk/Operators/Or.cs returns the first truthy operand's value and And.cs the
// first falsy one's, or the last operand's, in github.com/actions/runner at b5b7986cd65e and
// unchanged in v2.339.1. The tests hold Draugr's reading of an expression, not GitHub's, so a
// change to those two files has to be read here.
func writeAccessValue(e string) ([]string, bool) {
	tokens, ok := expressionTokens(e)
	if !ok || len(tokens) == 0 {
		return nil, false
	}
	var inputs []string
	operand := true // an operand or "(" comes next, rather than an operator or ")"
	depth := 0
	for _, tok := range tokens {
		switch {
		case operand && tok == "(":
			depth++
		case operand && literalToken(tok):
			operand = false
		case operand && (tok == "github.event_name" || tok == "github.ref_type"):
			operand = false
		case operand && inputExpression.MatchString(tok):
			if name := inputExpression.FindStringSubmatch(tok)[1]; !slices.Contains(inputs, name) {
				inputs = append(inputs, name)
			}
			operand = false
		case !operand && (tok == "||" || tok == "&&"):
			operand = true
		case !operand && tok == ")" && depth > 0:
			depth--
		default:
			return nil, false
		}
	}
	if operand || depth != 0 {
		return nil, false
	}
	return inputs, true
}

// expressionToken is one token of a ${{ }} expression: a quoted string, with ” standing for a quote,
// an operator of one or two characters, or a run of the characters a name or a number is made of.
var expressionToken = regexp.MustCompile(`\s*('(?:[^']|'')*'|\|\||&&|==|!=|<=|>=|[()!<>\[\],]|[A-Za-z0-9_.*-]+)`)

// expressionTokens splits e into its tokens, or false where something in it is none.
func expressionTokens(e string) ([]string, bool) {
	var out []string
	rest := strings.TrimSpace(e)
	for rest != "" {
		m := expressionToken.FindStringSubmatchIndex(rest)
		if m == nil || m[0] != 0 {
			return nil, false
		}
		out = append(out, rest[m[2]:m[3]])
		rest = strings.TrimSpace(rest[m[1]:])
	}
	return out, true
}

// literalToken reports whether tok is a literal: a quoted string, a number, true, false or null.
func literalToken(tok string) bool {
	if strings.HasPrefix(tok, "'") {
		return len(tok) >= 2 && strings.HasSuffix(tok, "'")
	}
	switch tok {
	case "true", "false", "null":
		return true
	}
	_, err := strconv.ParseFloat(tok, 64)
	return err == nil
}

// triggersOf is the events the workflow's on: names, as a scalar, a list or a mapping, or false
// where it names none Draugr can read.
func triggersOf(root *yaml.Node) (map[string]bool, bool) {
	on := mapValue(root, "on")
	if on == nil {
		return nil, false
	}
	out := map[string]bool{}
	switch on.Kind {
	case yaml.ScalarNode:
		out[on.Value] = true
	case yaml.SequenceNode:
		for _, e := range on.Content {
			out[resolve(e).Value] = true
		}
	case yaml.MappingNode:
		for i := 0; i < len(on.Content); i += 2 {
			out[resolve(on.Content[i]).Value] = true
		}
	default:
		return nil, false
	}
	return out, true
}

// inputDefault is the default a reusable workflow declares for its input name, "" for none.
func inputDefault(root *yaml.Node, name string) string {
	call := mapValue(mapValue(root, "on"), "workflow_call")
	input := mapValueFold(mapValue(call, "inputs"), name)
	if d := mapValue(input, "default"); d != nil && d.Kind == yaml.ScalarNode {
		return d.Value
	}
	return ""
}

// resolve is the node an alias stands for, or n itself.
func resolve(n *yaml.Node) *yaml.Node {
	if n != nil && n.Kind == yaml.AliasNode && n.Alias != nil {
		return n.Alias
	}
	return n
}

// mapEntry is the key and value of the mapping n under key, nil for both where n is no mapping or
// holds no such key.
func mapEntry(n *yaml.Node, key string) (*yaml.Node, *yaml.Node) {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil, nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i], resolve(n.Content[i+1])
		}
	}
	return nil, nil
}

// mapValue is the value of the mapping n under key, nil where there is none.
func mapValue(n *yaml.Node, key string) *yaml.Node {
	_, v := mapEntry(n, key)
	return v
}

// mapValueFold is mapValue with the key matched without regard to case, so a caller that spells an
// input's name in another case is still read rather than taken to pass nothing.
func mapValueFold(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if strings.EqualFold(n.Content[i].Value, key) {
			return resolve(n.Content[i+1])
		}
	}
	return nil
}
