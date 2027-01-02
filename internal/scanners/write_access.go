package scanners

import (
	"io/fs"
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

// writeAccessCallerDepth is how many files deep the callers of a reusable workflow or a local action
// are read. A chain of callers longer than this keeps the finding at its band.
const writeAccessCallerDepth = 4

// localActionsDir is where a repository keeps the actions its own workflows use. An action anywhere
// else, the repository's root included, is laid out for other repositories to use.
const localActionsDir = ".github/actions"

// shellInjectionRule reports whether ruleID is Semgrep's GitHub Actions run-shell-injection rule,
// under any prefix Semgrep gave it.
func shellInjectionRule(ruleID string) bool {
	return strings.HasSuffix(ruleID, "run-shell-injection")
}

// expressionPattern is a `${{ … }}` expression, with what is between the braces.
var expressionPattern = regexp.MustCompile(`(?s)\$\{\{(.*?)\}\}`)

// inputExpression is an input of the workflow or action the expression is written in.
var inputExpression = regexp.MustCompile(`^inputs\.([A-Za-z_][A-Za-z0-9_-]*)$`)

// eventInputExpression is an input of the workflow_dispatch event that started the run, which every
// workflow and action in the run reads the same.
var eventInputExpression = regexp.MustCompile(`^github\.event\.inputs\.([A-Za-z_][A-Za-z0-9_-]*)$`)

// matrixExpression is one value of the job's matrix. A value nested in it, `matrix.os.name`, is none.
var matrixExpression = regexp.MustCompile(`^matrix\.([A-Za-z_][A-Za-z0-9_-]*)$`)

// dispatchPattern is a command or call that dispatches a workflow from inside one: the GitHub CLI's
// `gh workflow run`, the Octokit method actions/github-script exposes, and the REST endpoints for a
// workflow dispatch and a repository dispatch, both of which end in `/dispatches`.
var dispatchPattern = regexp.MustCompile(`gh\s+workflow\s+run|createWorkflowDispatch|/dispatches`)

// markWriteAccess reads, for each Semgrep run-shell-injection finding in a workflow or a local action
// under dir, the step it is on, and marks it sarif.AsideWriteAccess where only people with write
// access to the repository set every value the step inserts into its script. The ranking then holds
// it at P4.
//
// A value qualifies where it is one of these:
//   - the event's name or the kind of ref, which GitHub sets from a fixed list
//   - a value of a matrix the job writes out as literals
//   - an input of a workflow dispatched by hand, which needs write access
//   - an input of a reusable workflow or a local action that every caller in the repository passes
//     a value that qualifies
//
// An input of a dispatched workflow does not qualify in a repository one of whose workflows or
// actions dispatches workflows, because GitHub runs a dispatched workflow even when the GITHUB_TOKEN
// of a run a pull request started sends the dispatch, with inputs that run chose.
//
// Nor does it where a run somebody without write access can start may be able to dispatch one: see
// outsiderDispatch.
//
// Every other finding of the rule keeps its band, and Result.WriteAccess records why: another
// value, a file Draugr cannot read, a caller it cannot account for, or the setting.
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

// workflowRepo is the workflows and actions of one repository's checkout, each read once.
type workflowRepo struct {
	dir  string
	docs map[string]*workflowDoc
	// listed says files holds the workflows, or listErr why they could not be listed.
	listed  bool
	files   []string
	listErr bool
	// actionsListed says actionFiles holds every action in the checkout, or actionsErr that they
	// could not be listed.
	actionsListed bool
	actionFiles   []string
	actionsErr    bool
	// dispatcher is why an input of a dispatched workflow does not qualify, "" where it does, once
	// dispatchRead is set.
	dispatchRead bool
	dispatcher   string
}

// workflowDoc is one workflow or action file as read: its text, and its YAML where it parses.
type workflowDoc struct {
	text string
	root *yaml.Node
	// nodes is every node of the document, in the order they are written.
	nodes []*yaml.Node
	// why is the reason the workflow cannot be read, "" where it parsed.
	why string
}

// workflowCaller is what calls a reusable workflow, a job, or uses a local action, a step.
type workflowCaller struct {
	file string
	// node holds the caller's uses: and with:.
	node *yaml.Node
	// jobs is the job the caller is or runs in, whose matrix its values may read. Empty for a step of
	// an action, which runs in the jobs of whatever uses the action.
	jobs []*yaml.Node
}

// valueReads is what an expression reads that is set somewhere else: inputs of the file it is in,
// inputs of the event that dispatched the run, and values of the job's matrix.
type valueReads struct {
	inputs, event, matrix []string
}

// add appends what o reads, each name once.
func (v *valueReads) add(o valueReads) {
	v.inputs = appendNew(v.inputs, o.inputs...)
	v.event = appendNew(v.event, o.event...)
	v.matrix = appendNew(v.matrix, o.matrix...)
}

// appendNew appends to list each of names it does not hold.
func appendNew(list []string, names ...string) []string {
	for _, n := range names {
		if !slices.Contains(list, n) {
			list = append(list, n)
		}
	}
	return list
}

// workflow is the workflow or action at uri, a path relative to the checkout, read once.
func (w *workflowRepo) workflow(uri string) *workflowDoc {
	if doc, ok := w.docs[uri]; ok {
		return doc
	}
	doc := &workflowDoc{}
	w.docs[uri] = doc
	raw, err := os.ReadFile(filepath.Join(w.dir, filepath.FromSlash(uri))) // #nosec G304 -- a workflow or action inside the checkout
	if err != nil {
		doc.why = uri + " cannot be read"
		return doc
	}
	doc.text = string(raw)
	var node yaml.Node
	if yaml.Unmarshal(raw, &node) != nil || node.Kind != yaml.DocumentNode || len(node.Content) == 0 ||
		node.Content[0].Kind != yaml.MappingNode {
		doc.why = uri + " does not parse"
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

// actions lists every action in the checkout, wherever it is, as paths relative to it, or false
// where a directory cannot be read. An action outside localActionsDir can use one inside it.
func (w *workflowRepo) actions() ([]string, bool) {
	if !w.actionsListed {
		w.actionsListed = true
		err := filepath.WalkDir(w.dir, func(p string, d fs.DirEntry, err error) error {
			switch {
			case err != nil:
				return err
			case d.IsDir() && d.Name() == ".git":
				return filepath.SkipDir
			case !d.IsDir() && actionFile(d.Name()):
				rel, err := filepath.Rel(w.dir, p)
				if err != nil {
					return err
				}
				w.actionFiles = append(w.actionFiles, filepath.ToSlash(rel))
			}
			return nil
		})
		w.actionsErr = err != nil
	}
	return w.actionFiles, !w.actionsErr
}

// isLocalAction reports whether uri, a clean path, is an action in localActionsDir.
func isLocalAction(uri string) bool {
	return strings.HasPrefix(uri, localActionsDir+"/") && actionFile(uri)
}

// workflowFile reports whether name is a file GitHub reads as a workflow, by its extension.
func workflowFile(name string) bool {
	return strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml")
}

// read is the values the step on line of the workflow or local action at uri inserts, where only
// people with write access set each of them, or why the finding keeps its band.
func (w *workflowRepo) read(uri string, line int) ([]string, string) {
	uri = path.Clean(uri)
	isWorkflow := path.Dir(uri) == workflowsDir && workflowFile(uri)
	if !insideCheckout(uri) || !isWorkflow && !isLocalAction(uri) {
		return nil, "the file is not a workflow in " + workflowsDir + " or an action in " + localActionsDir
	}
	doc := w.workflow(uri)
	if doc.why != "" {
		return nil, doc.why
	}
	run, jobs := runAt(doc, line)
	if run == nil {
		return nil, "the flagged line is not in a step's run: block"
	}
	exprs := expressions(run.Value)
	if len(exprs) == 0 {
		return nil, "the step's run: block inserts no ${{ }} expression"
	}
	reads, bad := readValues(exprs, jobs)
	if bad != "" {
		return nil, "the step inserts " + bad
	}
	if why := w.readsSet(uri, reads, 0, map[string]bool{}); why != "" {
		return nil, why
	}
	return exprs, ""
}

// readValues is what exprs read, in a step or a caller that runs in each of jobs, or the first of
// them that people without write access may set, with why where the expression alone does not say.
func readValues(exprs []string, jobs []*yaml.Node) (valueReads, string) {
	var out valueReads
	for _, e := range exprs {
		reads, ok := writeAccessValue(e)
		if !ok {
			return valueReads{}, e
		}
		for _, name := range reads.matrix {
			if why := matrixSet(jobs, name); why != "" {
				return valueReads{}, e + ", and " + why
			}
		}
		out.add(reads)
	}
	return out, ""
}

// matrixSet is "" where each of jobs writes out every value its matrix gives name as a literal, and
// otherwise why not. Another key of the matrix may be an expression: it sets no value of this one.
func matrixSet(jobs []*yaml.Node, name string) string {
	if len(jobs) == 0 {
		return "an action reads the matrix of whatever job uses it"
	}
	for _, job := range jobs {
		matrix := mapValue(mapValue(job, "strategy"), "matrix")
		if matrix == nil || matrix.Kind != yaml.MappingNode {
			return "the job's matrix is not written out"
		}
		found := false
		if values := mapValueFold(matrix, name); values != nil {
			if values.Kind != yaml.SequenceNode || !literals(values.Content) {
				return "the job's matrix does not list its values as literals"
			}
			found = true
		}
		if include := mapValueFold(matrix, "include"); include != nil {
			if include.Kind != yaml.SequenceNode {
				return "the job's matrix takes its include from an expression"
			}
			for _, entry := range include.Content {
				entry = resolve(entry)
				if entry.Kind != yaml.MappingNode || holdsExpression(entry, 0) {
					return "the job's matrix has an expression in its include"
				}
				if v := mapValueFold(entry, name); v != nil {
					if v.Kind != yaml.ScalarNode {
						return "the job's matrix does not list its values as literals"
					}
					found = true
				}
			}
		}
		if !found {
			return "the job's matrix sets no such value"
		}
	}
	return ""
}

// literals reports whether each of nodes is a scalar that holds no expression.
func literals(nodes []*yaml.Node) bool {
	for _, n := range nodes {
		if n = resolve(n); n.Kind != yaml.ScalarNode || strings.Contains(n.Value, "${{") {
			return false
		}
	}
	return true
}

// expressionSearchDepth bounds how deep holdsExpression reads, so an alias inside its own anchor ends.
const expressionSearchDepth = 20

// holdsExpression reports whether n or anything under it holds an expression, or nests deeper than
// expressionSearchDepth.
func holdsExpression(n *yaml.Node, depth int) bool {
	n = resolve(n)
	if depth > expressionSearchDepth || strings.Contains(n.Value, "${{") {
		return true
	}
	for _, c := range n.Content {
		if holdsExpression(c, depth+1) {
			return true
		}
	}
	return false
}

// dispatches is why an input of a dispatched workflow may be set without write access: a workflow or
// an action in the repository dispatches workflows, or a run somebody without write access can start
// may be able to. It is "" where the files show that neither holds.
func (w *workflowRepo) dispatches() string {
	if !w.dispatchRead {
		w.dispatchRead = true
		if w.dispatcher = w.findDispatcher(); w.dispatcher == "" {
			w.dispatcher = w.outsiderDispatch()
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

func (w *workflowRepo) findDispatcher() string {
	files, ok := w.workflows()
	if !ok {
		return "the workflows in " + workflowsDir + " cannot be listed"
	}
	for _, f := range files {
		doc := w.workflow(f)
		triggers, _ := triggersOf(doc.root)
		// A workflow that does not parse is read by its text alone, so a trigger in it still counts.
		if dispatchPattern.MatchString(doc.text) || triggers["repository_dispatch"] ||
			(doc.root == nil && strings.Contains(doc.text, "repository_dispatch")) {
			return "a workflow in this repository dispatches workflows: " + f
		}
	}
	actions, ok := w.actions()
	if !ok {
		return actionsUnlisted
	}
	for _, f := range actions {
		if dispatchPattern.MatchString(w.workflow(f).text) {
			return "an action in this repository dispatches workflows: " + f
		}
	}
	return ""
}

// actionsUnlisted is why a finding keeps its band where the checkout's actions cannot be listed.
const actionsUnlisted = "the actions in this repository cannot be listed"

// readsSet is "" where only people with write access set each input in reads, which the workflow or
// local action at uri reads, and otherwise why the finding keeps its band. depth is how many callers
// deep uri is from the file the finding is in, and visiting the files whose callers are being read.
//
// A workflow's input is set by whoever starts the workflow. One dispatched by hand takes its inputs
// from someone with write access, and an event that is neither a dispatch nor a call carries none. A
// reusable workflow and an action take theirs from every caller in the repository.
func (w *workflowRepo) readsSet(uri string, reads valueReads, depth int, visiting map[string]bool) string {
	if len(reads.inputs) == 0 && len(reads.event) == 0 {
		return ""
	}
	if len(reads.event) > 0 {
		if why := w.dispatches(); why != "" {
			return why
		}
	}
	doc := w.workflow(uri)
	if doc.why != "" {
		return doc.why
	}
	names := reads.inputs
	if actionFile(uri) {
		if !isLocalAction(uri) {
			return "the action " + uri + " is outside " + localActionsDir + ", where other repositories may use it"
		}
	} else {
		names = appendNew(slices.Clone(names), reads.event...)
		triggers, ok := triggersOf(doc.root)
		if !ok {
			return uri + " has no on: triggers Draugr can read"
		}
		if triggers["workflow_dispatch"] {
			if why := w.dispatches(); why != "" {
				return why
			}
		}
		if !triggers["workflow_call"] {
			return ""
		}
	}
	if visiting[uri] {
		return "the callers of " + uri + " call each other in a cycle"
	}
	callers, why := w.callersOf(uri)
	if why != "" {
		return why
	}
	if len(callers) == 0 {
		return "nothing in this repository calls " + uri + ", which takes its inputs from its caller"
	}
	visiting[uri] = true
	defer delete(visiting, uri)
	for _, c := range callers {
		next, why := passed(uri, doc.root, c, names)
		if why != "" {
			return why
		}
		if len(next.inputs) == 0 && len(next.event) == 0 {
			continue
		}
		if depth+1 > writeAccessCallerDepth {
			return "the callers of " + uri + " nest more than " + strconv.Itoa(writeAccessCallerDepth) + " files deep"
		}
		if why := w.readsSet(c.file, next, depth+1, visiting); why != "" {
			return why
		}
	}
	return ""
}

// passed is what the caller c reads in the values it passes for names, the inputs of the reusable
// workflow or action at uri whose root is called, or why a value it passes, or the default it leaves
// one to, is one people without write access may set.
func passed(uri string, called *yaml.Node, c workflowCaller, names []string) (valueReads, string) {
	with := mapValue(c.node, "with")
	if with != nil && with.Kind != yaml.MappingNode {
		return valueReads{}, "a caller passes a value Draugr cannot read (" + c.file + ")"
	}
	var next valueReads
	for _, name := range names {
		v := mapValueFold(with, name)
		if v == nil {
			// GitHub evaluates an action's default in the job that uses it, and a reusable workflow's
			// before any job, so only the first may read a matrix.
			var jobs []*yaml.Node
			if actionFile(uri) {
				jobs = c.jobs
			}
			exprs := expressions(inputDefault(uri, called, name))
			reads, bad := readValues(exprs, jobs)
			if bad == "" && len(reads.inputs)+len(reads.event) > 0 {
				bad = strings.Join(exprs, " and ")
			}
			if bad != "" {
				return valueReads{}, "a caller leaves inputs." + name + " to its default, which inserts " + bad + " (" + c.file + ")"
			}
			continue
		}
		if v.Kind != yaml.ScalarNode {
			return valueReads{}, "a caller passes a value Draugr cannot read (" + c.file + ")"
		}
		reads, bad := readValues(expressions(v.Value), c.jobs)
		if bad != "" {
			return valueReads{}, "a caller passes " + bad + " (" + c.file + ")"
		}
		next.add(reads)
	}
	return next, ""
}

// callersOf is every job in the repository's workflows that calls the reusable workflow at uri, or
// every step of its workflows and actions that uses the local action at uri. It says why the callers
// cannot be known where a file that may hold one does not parse, or a caller names a file at the same
// path somewhere else, which may be this one.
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
		for _, job := range jobsOf(doc.root) {
			candidates := []*yaml.Node{job}
			if actionFile(uri) {
				candidates = stepsOf(job)
			}
			for _, n := range candidates {
				calls, why := w.calls(n, uri, f)
				if why != "" {
					return nil, why
				}
				if calls {
					out = append(out, workflowCaller{file: f, node: n, jobs: []*yaml.Node{job}})
				}
			}
		}
	}
	if !actionFile(uri) {
		return out, ""
	}
	actions, ok := w.actions()
	if !ok {
		return nil, actionsUnlisted
	}
	for _, f := range actions {
		doc := w.workflow(f)
		if doc.why != "" {
			return nil, "an action in this repository does not parse: " + f
		}
		for _, step := range stepsOf(mapValue(doc.root, "runs")) {
			calls, why := w.calls(step, uri, f)
			if why != "" {
				return nil, why
			}
			if calls {
				out = append(out, workflowCaller{file: f, node: step})
			}
		}
	}
	return out, ""
}

// calls reports whether the uses: of n, a job or a step in file, names the reusable workflow or the
// local action at uri, or why it may: it names the same path in another repository, or in another
// folder of the workspace, where a job may have checked this one out.
func (w *workflowRepo) calls(n *yaml.Node, uri, file string) (bool, string) {
	uses := mapValue(n, "uses")
	if uses == nil || uses.Kind != yaml.ScalarNode {
		return false, ""
	}
	target, action := uri, actionFile(uri)
	if action {
		target = path.Dir(uri)
	}
	local := localAction(uses.Value)
	if strings.EqualFold(local, target) {
		return true, ""
	}
	remote, _, _ := strings.Cut(uses.Value, "@")
	if strings.HasSuffix(strings.ToLower(path.Clean(remote)), "/"+strings.ToLower(target)) {
		if action {
			return false, "a step uses an action at the path of " + target + " in another place, which may be this one (" + file + ")"
		}
		return false, "a workflow calls another repository's workflow named " + path.Base(uri) +
			", which may be this one (" + file + ")"
	}
	if action && local != "" && w.sameFolder(local, target) {
		return false, "a step uses " + target + " through a link, " + local + " (" + file + ")"
	}
	return false, ""
}

// sameFolder reports whether a and b, paths relative to the checkout, are one folder once links are
// followed.
func (w *workflowRepo) sameFolder(a, b string) bool {
	one, err := filepath.EvalSymlinks(filepath.Join(w.dir, filepath.FromSlash(a)))
	if err != nil {
		return false
	}
	two, err := filepath.EvalSymlinks(filepath.Join(w.dir, filepath.FromSlash(b)))
	return err == nil && one == two
}

// jobsOf is the jobs of the workflow whose root is root, in the order they are written.
func jobsOf(root *yaml.Node) []*yaml.Node {
	jobs := mapValue(root, "jobs")
	if jobs == nil || jobs.Kind != yaml.MappingNode {
		return nil
	}
	var out []*yaml.Node
	for i := 1; i < len(jobs.Content); i += 2 {
		out = append(out, resolve(jobs.Content[i]))
	}
	return out
}

// stepsOf is the steps of n, a job or an action's runs:, in the order they are written.
func stepsOf(n *yaml.Node) []*yaml.Node {
	steps := mapValue(n, "steps")
	if steps == nil || steps.Kind != yaml.SequenceNode {
		return nil
	}
	var out []*yaml.Node
	for _, step := range steps.Content {
		out = append(out, resolve(step))
	}
	return out
}

// runAt is the run: value of the step whose run: block holds line, from its key to the next node
// of the document, and every job that runs it: more than one where a step is written once and used
// through an alias, and none for a step of an action. Nil where no step's run: block holds the line.
func runAt(doc *workflowDoc, line int) (*yaml.Node, []*yaml.Node) {
	holds := func(step *yaml.Node) *yaml.Node {
		key, value := mapEntry(step, "run")
		if key == nil || value.Kind != yaml.ScalarNode || line < key.Line || line >= nextLine(doc, key, value) {
			return nil
		}
		return value
	}
	for _, step := range stepsOf(mapValue(doc.root, "runs")) {
		if run := holds(step); run != nil {
			return run, nil
		}
	}
	var run *yaml.Node
	var jobs []*yaml.Node
	for _, job := range jobsOf(doc.root) {
		for _, step := range stepsOf(job) {
			if r := holds(step); r != nil && (run == nil || r == run) {
				run = r
				if !slices.Contains(jobs, job) {
					jobs = append(jobs, job)
				}
			}
		}
	}
	return run, jobs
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

// writeAccessValue reports whether the expression e reads only values that people with write access
// may be the only ones to set, and which of them are set elsewhere, each once: inputs, which readsSet
// follows, and values of the job's matrix, which matrixSet reads. The event's name and the kind of
// ref are set by GitHub from a fixed list. Such values may be joined with || and &&, in parentheses,
// to literals the workflow's author wrote: GitHub's || and && return one of their operands, so the
// step can insert only one of them. Any other operator, a function, a comparison or an index keeps
// the band, as does an expression that does not parse.
//
// GitHub's expressions page lists || and && as "Or" and "And" and does not say what they return.
// This rule rests on the runner's evaluator instead, which runs a step's expressions:
// src/Sdk/Expressions/Sdk/Operators/Or.cs returns the first truthy operand's value and And.cs the
// first falsy one's, or the last operand's, in github.com/actions/runner at b5b7986cd65e and
// unchanged in v2.339.1. The tests hold Draugr's reading of an expression, not GitHub's, so a
// change to those two files has to be read here.
func writeAccessValue(e string) (valueReads, bool) {
	tokens, ok := expressionTokens(e)
	if !ok || len(tokens) == 0 {
		return valueReads{}, false
	}
	var reads valueReads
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
			reads.inputs = appendNew(reads.inputs, inputExpression.FindStringSubmatch(tok)[1])
			operand = false
		case operand && eventInputExpression.MatchString(tok):
			reads.event = appendNew(reads.event, eventInputExpression.FindStringSubmatch(tok)[1])
			operand = false
		case operand && matrixExpression.MatchString(tok):
			reads.matrix = appendNew(reads.matrix, matrixExpression.FindStringSubmatch(tok)[1])
			operand = false
		case !operand && (tok == "||" || tok == "&&"):
			operand = true
		case !operand && tok == ")" && depth > 0:
			depth--
		default:
			return valueReads{}, false
		}
	}
	if operand || depth != 0 {
		return valueReads{}, false
	}
	return reads, true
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

// inputDefault is the default the reusable workflow or action at uri declares for its input name, ""
// for none.
func inputDefault(uri string, root *yaml.Node, name string) string {
	inputs := mapValue(root, "inputs")
	if !actionFile(uri) {
		inputs = mapValue(mapValue(mapValue(root, "on"), "workflow_call"), "inputs")
	}
	if d := mapValue(mapValueFold(inputs, name), "default"); d != nil && d.Kind == yaml.ScalarNode {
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
