package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"
	"golang.org/x/mod/semver"

	"github.com/draugr-dev/draugr/internal/builtins"
	"github.com/draugr-dev/draugr/internal/draugrhome"
	"github.com/draugr-dev/draugr/internal/login"
	"github.com/draugr-dev/draugr/internal/needs"
	"github.com/draugr-dev/draugr/internal/netpolicy"
	"github.com/draugr-dev/draugr/internal/preflight"
	"github.com/draugr-dev/draugr/internal/registry"
	"github.com/draugr-dev/draugr/internal/sagafetch"
	"github.com/draugr-dev/draugr/internal/scanners"
	"github.com/draugr-dev/draugr/internal/selfupdate"
	"github.com/draugr-dev/draugr/internal/surfaces"
	"github.com/draugr-dev/draugr/internal/tools"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"

	"github.com/draugr-dev/draugr/internal/controllers"
	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/internal/exploitdata"
	"github.com/draugr-dev/draugr/pkg/report"
	"github.com/draugr-dev/draugr/pkg/skald"
	"github.com/draugr-dev/draugr/pkg/tui"
)

type doctorOptions struct {
	json bool
	// failOnUncovered turns the uncovered-surface note into a failure. Off by default: a
	// deliberately narrow descriptor is a legitimate thing to have, and a preflight that fails on
	// a choice somebody made is one people learn to ignore.
	failOnUncovered bool
	// strict does the same for a tool that is not the version Draugr tests.
	strict bool
	// requirePolicy is --policy: the organization's policy has to be checked.
	requirePolicy bool
	// The scope a scan takes, so a preflight checks the targets that scan would read.
	components, controls, labels, exposure, criticality []string
	// allowEffects are the scan's --allow-effects, so both commands judge one run.
	allowEffects []string
}

// doctorRun is what runDoctor needs from the command's flags.
//
// A struct rather than two more parameters: they are both booleans, and adjacent unlabeled
// booleans at a call site are a thing nobody can read and everybody eventually transposes.
type doctorRun struct {
	json            bool
	failOnUncovered bool
	// strict turns "not the version we tested" from a note into a failure, for a pipeline that
	// would rather stop than scan with a build nothing has exercised. Off by default: a different
	// version is very likely fine, and a check that fails on very-likely-fine is one people stop
	// running.
	strict bool
	// reach checks each target the descriptor's scan would read. Set by the command; a test that
	// sets it supplies probes, so nothing leaves the machine.
	reach bool
	// offline skips the reachability checks that need the network, and reports each as not
	// checked.
	offline bool
	// requirePolicy makes an organization policy that could not be checked a failure.
	requirePolicy bool
	scope         engine.Scope
	probes        preflight.Probes
	// allowEffects are effects accepted for the run on top of the descriptor's.
	allowEffects []string
	// data reads the state of the scanners' data. Set by the command; nil reads none, so a test
	// asks no tool on the machine running it.
	data func(context.Context, *engine.Registry, *saga.Model) []engine.ScannerData
	// pins are the tools.<name>.version settings in effect, which a found tool is held to in place
	// of the version Draugr tests. Set by the command; nil holds every tool to Draugr's own.
	pins map[string]toolPin
}

func newDoctorCommand() *cobra.Command {
	opts := &doctorOptions{}
	cmd := &cobra.Command{
		Use:   "doctor [saga.yaml]",
		Short: "Check that a scan's tools are installed and its targets reachable",
		Long: "Report which external scanner tools are present, missing, or out of date, with an\n" +
			"install hint for each.\n\n" +
			"Given a Saga, also validates the descriptor, checks only the tools its enabled\n" +
			"controls need, lists the feeds its scan reads, and checks each target:\n" +
			"repositories resolve, paths exist, images are readable and hosts connect. Lists\n" +
			"what the scanners do besides reading, such as creating something in a cluster.\n" +
			"Without a Saga, checks every tool. Exits non-zero when the descriptor is invalid,\n" +
			"a required tool or feed is missing, a target check fails, the scan would\n" +
			"refuse a scanner because nobody accepted its effects, or provenance.unmatched:\n" +
			"fail applies to an image while cosign is off.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sagaPath := ""
			if len(args) == 1 {
				sagaPath = args[0]
			}
			if err := errors.Join(saga.CheckEffects("--allow-effects", opts.allowEffects)...); err != nil {
				return err
			}
			detect := func(ctx context.Context, t tools.Tool) tools.Status {
				return tools.Detect(ctx, t, nil, nil)
			}
			// The root --offline, read through the policy it sets, so doctor and every fetch it
			// reaches answer the same question the same way.
			offline := netpolicy.Offline()
			// Best-effort update check (current vs latest), unless opted out. It never blocks or
			// fails the command: a short timeout, errors ignored.
			var latest func(context.Context) (string, error)
			if !netpolicy.SkipUpdateCheck() {
				latest = func(ctx context.Context) (string, error) {
					ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
					defer cancel()
					return selfupdate.LatestVersion(ctx, nil)
				}
			}
			// The pins `tools install` reads, so a tool is held to the build that command would put
			// in its place.
			pins, err := configuredToolPins()
			if err != nil {
				return err
			}
			run := doctorRun{
				json: opts.json, failOnUncovered: opts.failOnUncovered, strict: opts.strict,
				reach: true, offline: offline, requirePolicy: opts.requirePolicy,
				data: doctorData, pins: pins, allowEffects: opts.allowEffects,
				scope: engine.Scope{
					Components: opts.components, Controls: opts.controls, Labels: opts.labels,
					Exposure: exposures(opts.exposure), Criticality: criticalities(opts.criticality),
				},
			}
			return runDoctor(cmd.Context(), cmd.OutOrStdout(), builtins.Registry(), sagaPath, run, detect, latest)
		},
	}
	cmd.Flags().BoolVar(&opts.json, "json", false, "output results as JSON")
	cmd.Flags().BoolVar(&opts.strict, "strict", false,
		"also fail when a tool is not the version it is pinned to (tools.<name>.version), or the version "+
			"Draugr tests where it has no pin, not only when one is missing")
	cmd.Flags().BoolVar(&opts.failOnUncovered, "fail-on-uncovered", false,
		"fail if anything is listed under NOT CHECKED (listed either way)")
	// No --offline of its own. The root flag is the one that sets the network policy, and a local
	// flag of the same name shadows it: doctor would skip its own checks while every fetch it reached
	// still read the policy as online. DRAUGR_NO_UPDATE_CHECK=1 is the narrower request, skipping
	// only the release check.
	cmd.Flags().BoolVar(&opts.requirePolicy, "policy", false,
		"ask the draugr-api server the descriptor publishes to for the organization's policy, sending the token; "+
			"without it doctor sends no token, and with it not being able to check is an error")
	cmd.Flags().StringSliceVar(&opts.components, "components", nil,
		"check only the targets of these components")
	cmd.Flags().StringSliceVar(&opts.labels, "labels", nil,
		"check only the targets of components carrying these `key=value` labels; repeat for more, "+
			"one key twice means either value")
	cmd.Flags().StringSliceVar(&opts.exposure, "exposure", nil,
		"check only the targets of components declaring one of these exposures: "+
			strings.Join(namesOf(saga.Exposures), ", "))
	cmd.Flags().StringSliceVar(&opts.criticality, "criticality", nil,
		"check only the targets of components declaring one of these criticalities: "+
			strings.Join(namesOf(saga.Criticalities), ", "))
	cmd.Flags().StringSliceVar(&opts.controls, "controls", nil,
		"check only the targets these controls would read")
	cmd.Flags().StringSliceVar(&opts.allowEffects, "allow-effects", nil,
		"count these scanner effects as accepted ("+saga.EffectKindList()+"), as the same flag on draugr scan does")
	return cmd
}

// runDoctor validates the descriptor (when given) and reports tool availability. detect is
// injectable for testing. It returns an error, mapped to a non-zero exit. When the descriptor
// is invalid or any required tool is missing.
func runDoctor(
	ctx context.Context,
	w io.Writer,
	reg *engine.Registry,
	sagaPath string,
	run doctorRun,
	detect func(context.Context, tools.Tool) tools.Status,
	latest func(context.Context) (string, error),
) error {
	dv := draugrVersionReport(ctx, latest)
	if !run.json {
		writeDraugrLine(w, dv)
	}

	// Descriptor check: loading validates (parse + env-resolve + schema).
	var required []tools.Tool
	var model *saga.Model
	var detected *detection
	// inventoryOnly marks the no-descriptor run: it reports what is present without deciding
	// that anything is missing, because nothing has asked for anything yet.
	inventoryOnly := false
	if sagaPath != "" {
		loaded, err := doctorLoad(ctx, sagaPath, run.reach, run.offline)
		// The control names validate and scan check. A misspelled control passes the schema, so
		// without this doctor would call the descriptor valid and the scan would then refuse it.
		if err == nil {
			err = checkDescriptorControls(reg, sagaPath, loaded)
		}
		if err != nil {
			if run.json {
				_ = writeDoctorJSON(w, dv, &descriptorReport{Path: sagaPath, Valid: false, Error: err.Error()}, nil, nil, 0, nil, nil, nil, nil, nil, nil, nil)
			} else {
				col := tui.For(w)
				// The reason is carried by the error, which the CLI prints. Written here too it
				// appeared twice, verbatim, on adjacent lines.
				_, _ = fmt.Fprintf(w, "Descriptor  %s (%s)\n", col.Paint(tui.StyleFail, "✗ invalid"),
					sagaPath)
			}
			return fmt.Errorf("invalid descriptor: %w", err)
		}
		model = loaded
		// The controls config.detect turns on, as `draugr scan` turns them on, before anything below
		// reads which controls run.
		if detected, err = detectIn(model); err != nil {
			return err
		}
		// The configuration's controller defaults merged under the descriptor before anything reads
		// it, as `draugr scan` merges them, because a default that selects a scanner makes that
		// scanner's tool required. Everything below, the tools, the targets and the policy, then
		// describes the scan that would run.
		if _, _, err := applyConfigDefaults(ctx, model); err != nil {
			return err
		}
		required = detected.optionalTools(reg, needs.Tools(reg, model))
	} else {
		// No descriptor, so nothing has been selected and nothing is required. The catalog is an
		// inventory here. "what could Draugr use, and what have you got", and treating every entry as
		// required told a clean machine it was missing seven tools it may never need. kube-bench is
		// the clearest case: the default infrastructure scanner is native and needs no binary at all,
		// so demanding it is asking for a tool to run a scanner nobody chose.
		required = tools.All()
		inventoryOnly = true
	}

	// Computed before the tool table so both output paths and the verdict below read one answer.
	// A tool that is present is only half of "will this scan tell me what I think it will": the
	// other half is whether anything is looking at what the descriptor declares.
	var uncovered []string
	var unserved []engine.Unserved
	if model != nil {
		uncovered = surfaces.Uncovered(model)
		unserved = engine.New(reg, engine.WithScope(run.scope.Resolve(*model))).Unserved(*model)
	}

	var checks []preflight.Check
	var effects []plannedEffect
	if model != nil && run.reach {
		jobs, err := planScan(ctx, reg, model, run)
		if err != nil {
			return err
		}
		checks = append(checkTargets(ctx, jobs, run), checkTrustRoots(jobs)...)
		effects = plannedEffects(reg, jobs, model, run.allowEffects)
	}
	if model != nil {
		checks = append(checks, checkReportTemplates(model.Config.Publishers)...)
	}

	// The organization's policy, from the server the descriptor publishes to. Judged on the
	// descriptor as the scan would send it, with the machine's configured defaults merged under it.
	//
	// Asked only under --policy. Doctor is what somebody runs on a descriptor they have not
	// reviewed yet, and asking means sending the token to the server it names.
	var orgPolicy *skald.PolicyCheck
	var askedAs []login.Login
	if model != nil {
		held := ""
		switch {
		case run.offline:
			held = policyOffline
		case !run.requirePolicy:
			held = policyNotAsked
		}
		var err error
		orgPolicy, askedAs, err = checkOrgPolicyAs(ctx, model, (&saga.Resolved{Model: model}).Effective(), held)
		if err != nil {
			return err
		}
	}

	statuses := make([]tools.Status, 0, len(required))
	missing, unwritable := 0, 0
	for _, t := range required {
		st := detect(ctx, t)
		// A tool that cannot write its database or its settings stops partway through the scan,
		// in its own words, after doctor would have said everything was ready.
		if st.Found {
			st.Unwritable = tools.UnwritableFor(t.Binary)
		}
		statuses = append(statuses, st)
		if !st.Found && !t.Optional {
			missing++ // optional tools (e.g. cosign) are reported but don't fail the check
		}
		// A tool present but missing its data cannot run either, and this is the whole reason
		// doctor exists: to answer "is a scan going to fail for something absent" before the
		// scan, rather than leaving the tool to complain about a symptom afterwards.
		if st.Found && st.DataChecked && !st.DataFound && !t.Optional {
			missing++
		}
		if len(st.Unwritable) > 0 && !t.Optional {
			unwritable++
		}
	}

	var data []engine.ScannerData
	if run.data != nil {
		data = run.data(ctx, reg, model)
	}
	feedStates, err := doctorFeeds(reg, model, time.Now())
	if err != nil {
		return err
	}

	if run.json {
		var desc *descriptorReport
		if sagaPath != "" {
			desc = &descriptorReport{Path: sagaPath, Valid: true}
		}
		if err := writeDoctorJSON(w, dv, desc, statuses, run.pins, missing, uncovered, unserved, checks, orgPolicy, data, feedStates, effects); err != nil {
			return err
		}
	} else {
		if sagaPath != "" {
			col := tui.For(w)
			_, _ = fmt.Fprintf(w, "Descriptor  %s %s\n",
				col.Paint(tui.StylePass, "✓ valid"), col.Paint(tui.StyleMuted, "("+sagaPath+")"))
			detected.writeDoctor(w, reg)
			// The TOOLS heading has no blank line of its own above it; every later section does.
			if len(statuses) > 0 {
				_, _ = fmt.Fprintln(w)
			}
		}
		// No heading over an empty table. "No external tools required." closes the report and says
		// it, and a bare header row above it reads as a list that failed to print.
		if len(statuses) > 0 {
			writeDoctorTable(w, statuses, run.pins)
		}
		writeDoctorData(w, data, feedStates)
		if len(checks) > 0 {
			writeTargetChecks(w, checks)
		}
		writePlannedEffects(w, effects)
		if orgPolicy != nil {
			_, _ = fmt.Fprintln(w)
			// Whose sign-in the server judged the descriptor for, since a login is a person's and the
			// same descriptor can be judged differently for another organization.
			col := tui.For(w)
			var under []string
			for _, l := range askedAs {
				under = append(under, doctorLoginLine(col, l))
			}
			report.WritePolicyTableWith(w, col, orgPolicy, model.ProjectName(), under)
		}
		writeNetworkCalls(w, reg, model)
		if model != nil {
			printUncoveredSurfaceNote(w, model, unserved)
			printUntrackedNote(w, model)
		}
	}

	// Asked for, so it decides the exit code, with a descriptor or without one.
	strictErr := func() error {
		if !run.strict {
			return nil
		}
		if c := offTargetCounts(statuses, run.pins); c.tools > 0 {
			return fmt.Errorf("%s; run `draugr tools install --force`, or drop --strict to accept %s",
				offTargetPhrase(c), english.Choose(c.tools, "it", "them"))
		}
		return nil
	}
	if missing > 0 && inventoryOnly {
		// Reported, not failed. Which of these matter depends on a descriptor, and there is not one.
		// `draugr doctor <saga>` is the question with an answer.
		if !run.json {
			_, _ = fmt.Fprintf(w, "\n%s\n", tui.For(w).Paint(tui.StyleMuted,
				fmt.Sprintf("%d of these are not installed. Which you need depends on your "+
					"descriptor. Run `draugr doctor <saga>` to check just those, or "+
					"`draugr tools install` to fetch the ones it can; the Notes column says where the rest "+
					"come from.", missing)))
		}
	}
	if unwritable > 0 && inventoryOnly && !run.json {
		_, _ = fmt.Fprintf(w, "\n%s\n", tui.For(w).Paint(tui.StyleMuted, unwritableAdvice(statuses)))
	}
	if (missing > 0 || unwritable > 0) && inventoryOnly {
		// --strict asks about the tools that are present, and a missing one does not answer that.
		return strictErr()
	}
	// With a descriptor, a missing tool is the larger problem, so its message leads and --strict
	// answers when nothing is missing. Either way the command exits non-zero.
	if missing == 0 && unwritable == 0 {
		if err := strictErr(); err != nil {
			return err
		}
	}
	if missing > 0 {
		// The advice is the error rather than a line above it. Printed as both, the count and the
		// remedy appeared on one line and the count again on the next, which is the same fact
		// twice in the place a reader is already deciding what to do. JSON callers get the
		// structure and the exit code, and no prose either way.
		advice := missingToolsAdvice(statuses)
		if run.json {
			return errors.New(advice)
		}
		return fmt.Errorf("%s", advice)
	}
	if unwritable > 0 {
		return errors.New(unwritableAdvice(statuses))
	}
	if advice := feedAdvice(feedStates); advice != "" {
		return errors.New(advice)
	}
	if advice := effectAdvice(effects); advice != "" {
		return errors.New(advice)
	}
	// After the missing-tool checks and before the surface note: a target this machine cannot
	// reach fails the scan the way a missing tool does, where an uncovered surface only narrows it.
	if n := preflight.FailedCount(checks); n > 0 {
		return fmt.Errorf("%s failed", english.Count(n, "target check"))
	}
	// A scan of this descriptor would be refused or would fail its gate, which is the answer doctor
	// exists to give before the scan. --policy adds that not knowing is also a failure.
	if run.requirePolicy {
		if err := requirePolicy(orgPolicy); err != nil {
			return err
		}
	}
	if orgPolicy != nil {
		switch orgPolicy.Outcome {
		case skald.PolicyRefuse:
			return fmt.Errorf("the organization's policy would refuse a scan of this descriptor: %s", refusedRules(orgPolicy))
		case skald.PolicyFail:
			return fmt.Errorf("the organization's policy would fail a scan of this descriptor: %s", failingRules(orgPolicy))
		}
	}
	// The scan would fail on it, as it would on a missing tool, so no flag decides this one.
	var failing []string
	for _, u := range unserved {
		if u.Required != "" {
			failing = append(failing, controllers.ScannersOffWarning(u.Control, u.Component, u.Scanners, u.Names(), u.Required))
		}
	}
	if len(failing) > 0 {
		return errors.New(strings.Join(failing, "\n"))
	}

	// After the missing-tool checks, because a tool that is absent stops the scan outright while
	// an uncovered surface only narrows it, and the more serious answer should be the one given.
	//
	// The descriptor's gate.failOnCaveats is read as well, so the preflight and the scan cannot
	// disagree: a descriptor whose scan would fail on not-checked fails here, before any scanner
	// runs, without anybody remembering the flag.
	if gaps := len(uncovered) + len(engine.UnservedLines(unserved)); gaps > 0 && (run.failOnUncovered || failsOnNotChecked(model)) {
		said := english.Count(len(uncovered), "declared surface") + " no enabled control looks at"
		failed := english.Count(len(uncovered), "declared surface") + " not covered by an enabled control"
		if len(unserved) > 0 {
			said = english.Count(gaps, "gap") + " under NOT CHECKED"
			failed = said
		}
		why := "--fail-on-uncovered was set"
		if !run.failOnUncovered {
			why = "config.gate.failOnCaveats lists not-checked"
		}
		if !run.json {
			_, _ = fmt.Fprintf(w, "\n%s\n", tui.For(w).Paint(tui.StyleFail,
				fmt.Sprintf("%s, and %s.", said, why)))
		}
		return errors.New(failed)
	}
	if !run.json {
		// "All required tools present" over an empty table is ambiguous: it reads the same
		// whether nothing was needed or nothing was checked. The two are worth telling apart,
		// because the second is a bug and looks exactly like the first.
		msg := "All required tools present."
		if len(required) == 0 {
			// Deliberately not "…because everything runs natively": this is also the answer when
			// no control is enabled at all, and claiming otherwise would describe a scan that
			// was never planned.
			msg = "No external tools required."
		}
		_, _ = fmt.Fprintln(w, "\n"+tui.For(w).Paint(tui.StylePass, msg))
	}
	return nil
}

// doctorLoad loads the descriptor. When targets are to be checked, remote fragments are fetched
// as `validate` fetches them, because a fragment that cannot be fetched is the first target a scan
// fails on.
func doctorLoad(ctx context.Context, path string, reach, offline bool) (*saga.Model, error) {
	// Offline, a remote fragment is not fetched, and the loader that fetches nothing is the one used.
	if !reach || offline {
		return saga.LoadFile(path)
	}
	fetcher := sagafetch.New(ctx)
	defer fetcher.Close()
	res, err := saga.ResolveFile(path, fetcher)
	if err != nil {
		return nil, err
	}
	return res.Model, nil
}

// planScan plans the scan the flags describe.
//
// Planned by the engine rather than read off the descriptor, so the targets are the ones the scan
// would read: a repository no enabled control scans is not checked, and one two components share is
// checked once. Every effect is allowed, so a scanner the scan would refuse is planned too, and
// plannedEffects says which those are.
func planScan(ctx context.Context, reg *engine.Registry, model *saga.Model, run doctorRun) ([]engine.PlannedJob, error) {
	if err := run.scope.Validate(*model, controlNames(reg)); err != nil {
		return nil, err
	}
	rootLocalRepositories(ctx, model)
	eng := engine.New(reg,
		engine.WithScope(run.scope.Resolve(*model)),
		engine.WithAllowedEffects([]string{
			string(plugin.EffectNetwork), string(plugin.EffectDisclosure),
			string(plugin.EffectMutate), string(plugin.EffectPrivilege),
		}))
	jobs, err := eng.Plan(*model)
	if err != nil {
		return nil, fmt.Errorf("the scan cannot be planned:\n  %s", strings.ReplaceAll(err.Error(), "\n", "\n  "))
	}
	return jobs, nil
}

// checkTargets checks each target the planned jobs would read.
func checkTargets(ctx context.Context, jobs []engine.PlannedJob, run doctorRun) []preflight.Check {
	targets := make([]plugin.Target, 0, len(jobs))
	for _, j := range jobs {
		targets = append(targets, j.Job.Target)
	}
	return preflight.Run(ctx, targets, preflight.Options{Offline: run.offline, Probes: run.probes})
}

// checkTrustRoots checks each Sigstore trust root file the planned jobs verify against, once. A scan
// whose file is missing checks no signature.
func checkTrustRoots(jobs []engine.PlannedJob) []preflight.Check {
	var out []preflight.Check
	seen := map[string]bool{}
	for _, pj := range jobs {
		path := scanners.TrustRootOf(pj.Job)
		if path == "" || seen[path] {
			continue
		}
		seen[path] = true
		c := preflight.Check{Kind: "trust root", Target: path, Status: preflight.Passed, Detail: "a Sigstore trusted root"}
		if err := scanners.CheckTrustRoot(path); err != nil {
			c.Status, c.Detail = preflight.Failed, err.Error()
		}
		out = append(out, c)
	}
	return out
}

// writeTargetChecks lists each target check and its result: a table when it fits the terminal, and
// otherwise each target on a line of its own with its result under it, as the scan's errors block
// does. A table cut to fit would cut the result, the one column a reader came for. An image's
// digest is shortened either way.
func writeTargetChecks(w io.Writer, checks []preflight.Check) {
	col := tui.For(w)
	_, _ = fmt.Fprintf(w, "\n%s\n", doctorHeading(col, "Targets"))
	targets := make([]string, len(checks))
	results := make([]tui.Cell, len(checks))
	widths := []int{len("Kind"), len("Target"), len("Result")}
	for i, c := range checks {
		targets[i] = c.Target
		if c.Kind == "image" {
			targets[i] = registry.ShortDigest(c.Target)
		}
		switch c.Status {
		case preflight.Passed:
			results[i] = tui.Styled(tui.StylePass, "✓ "+c.Detail)
		case preflight.Failed:
			results[i] = tui.Styled(tui.StyleFail, "✗ "+c.Detail)
		default:
			results[i] = tui.Styled(tui.StyleMuted, "not checked: "+c.Detail)
		}
		widths[0] = max(widths[0], utf8.RuneCountInString(c.Kind))
		widths[1] = max(widths[1], utf8.RuneCountInString(targets[i]))
		widths[2] = max(widths[2], utf8.RuneCountInString(results[i].Text))
	}
	if cols := tui.Columns(w); cols > 0 && widths[0]+widths[1]+widths[2]+4 > cols {
		for i, c := range checks {
			_, _ = fmt.Fprintf(w, "%s %s\n", c.Kind, targets[i])
			_, _ = fmt.Fprintf(w, "  %s\n", col.Paint(results[i].Style, results[i].Text))
		}
		return
	}
	t := tui.NewTable(col, "Kind", "Target", "Result")
	for i, c := range checks {
		t.Row(tui.PlainCell(c.Kind), tui.PlainCell(targets[i]), results[i])
	}
	t.Render(w)
}

func writeDoctorTable(w io.Writer, statuses []tools.Status, pins map[string]toolPin) {
	col := tui.For(w)
	// Named like every other block here. It was the one section with no heading, which made the
	// two that had one read as asides to it rather than as its equals.
	heading := doctorHeading(col, "Tools")
	if where := toolsLookedFor(); where != "" {
		heading += "  " + col.Paint(tui.StyleMuted, where)
	}
	_, _ = fmt.Fprintf(w, "%s\n", heading)
	t := tui.NewTable(col, "Tool", "Status", "Version", "Notes")
	for _, st := range statuses {
		status, version, notes := "✓ found", st.Version, st.Path
		style := tui.StylePass
		switch {
		case !st.Found && st.Tool.Optional:
			// Optional tools aren't a problem, so they mustn't read as one.
			status, notes, style = "– optional", "optional: "+installAdvice(st.Tool), tui.StyleMuted
		case !st.Found:
			status, notes, style = "✗ missing", "install: "+installAdvice(st.Tool), tui.StyleFail
		case st.DataChecked && !st.DataFound:
			// Found, runnable, and useless. Reported as a failure rather than a note, because it
			// fails a scan exactly as surely as the binary being absent.
			status, notes, style = "✗ no data", st.Tool.DataHint, tui.StyleFail
		case len(st.Unwritable) > 0:
			status, notes, style = "✗ can't write", unwritableNotes(st.Unwritable), tui.StyleFail
		default:
			// The status `tools list` gives the same copy. A tick would tell the reader the copy is
			// fine when nothing has checked its version.
			if st.Version == "" {
				status, style = versionUnknown()
			}
			if st.Err != nil {
				notes += " (version check failed)"
			}
			if st.DataChecked && st.DataDetail != "" {
				notes += " · " + st.DataDetail
			}
		}
		// Found and runnable, and not the build an install would fetch. In the row because this is
		// where somebody looks up one tool, and counted below because a machine that has not
		// reinstalled in a while has most of them and a mark on every row is not a mark. Never a
		// failure: refusing to work would be Draugr mistaking "I have not tested this" for "this is
		// wrong".
		//
		// A configured pin's file is named on its row whether or not the tool matches it, because
		// it is why the row is held to a version other than the one Draugr tests. The version is
		// named only when the tool is not at it.
		target := versionTargetFor(st.Tool.Binary, pins)
		switch {
		case target.pin != nil && versionOff(st, target):
			notes = fmt.Sprintf("%s · pinned to %s in %s", notes, target.version, herePath(target.pin.Path))
		case target.pin != nil:
			notes = fmt.Sprintf("%s · pinned in %s", notes, herePath(target.pin.Path))
		case versionOff(st, target):
			notes = fmt.Sprintf("%s · tested against %s", notes, target.version)
		}
		if buildGoBehind(st) {
			notes = fmt.Sprintf("%s · built with %s, older than %s", notes, st.BuildGo,
				tools.GoToolchain(st.Tool.Binary))
		}
		if version == "" {
			version = "-"
		}
		t.Row(
			tui.PlainCell(st.Tool.Binary),
			tui.Styled(style, status),
			tui.PlainCell(version),
			tui.Styled(tui.StyleMuted, notes),
		)
	}
	t.Render(w)

	// One line rather than eleven marks. An older scanner finds fewer things, and a scan that
	// quietly finds fewer things is the failure a security tool must not have, so this says the
	// count and the command that closes it rather than leaving a reader to compare two columns
	// fourteen times.
	if c := offTargetCounts(statuses, pins); c.tools > 0 {
		_, _ = fmt.Fprintf(w, "%s\n", col.Paint(tui.StyleAccent, fmt.Sprintf(
			"%s. `draugr tools install --force` %s.", offTargetPhrase(c), forceInstalls(c))))
	}
	if line := prowlerTablesNote(statuses); line != "" {
		_, _ = fmt.Fprintf(w, "%s\n", col.Paint(tui.StyleAccent, line))
	}
}

// toolsLookedFor says where the tools in the table were looked for: Draugr's own directory, which
// every command puts ahead of PATH, and then PATH. It names DRAUGR_HOME when that moved the
// directory, because a reader comparing the paths in the table with ~/.draugr/bin needs the reason
// they differ. "" when there is no directory to name.
func toolsLookedFor() string {
	dir, err := tools.BinDir()
	if err != nil {
		return ""
	}
	if draugrhome.FromEnv() {
		return fmt.Sprintf("looked for in %s (%s), then on PATH", dir, draugrhome.EnvVar)
	}
	return fmt.Sprintf("looked for in %s, then on PATH", shortHome(dir))
}

// prowlerTablesNote says when the prowler found is another release than the one the scanner's
// read tables come from (tools.ProwlerTablesVersion), and "" otherwise.
//
// Draugr does not install Prowler, so the version count above, which ends in `tools install`, cannot
// cover it, and its row has no version to be tested against. The tables decide which checks a denied
// read leaves unread, and a check whose reads changed between releases can have its result discarded
// though it ran, or kept though a read it needs was denied. Another release in either direction is
// untested, as versionOff holds for every tool. The fix differs: an older prowler is upgraded to the
// tables' release, while matching a newer one costs the checks Prowler added since, so the line says so.
func prowlerTablesNote(statuses []tools.Status) string {
	for _, st := range statuses {
		if st.Tool.Binary != "prowler" || !st.Found || st.Err != nil || st.Version == "" {
			continue
		}
		v, want := strings.TrimPrefix(st.Version, "v"), tools.ProwlerTablesVersion
		if v == want {
			return ""
		}
		const risk = "A check whose reads changed may have its result discarded though it ran, or kept " +
			"though a read it needs was denied."
		// A version semver cannot read ranks below every valid one, which would call it older.
		switch c := semver.Compare("v"+v, "v"+want); {
		case !semver.IsValid("v" + v):
		case c > 0:
			return fmt.Sprintf("prowler %s is newer than %s, the release Draugr's read tables come from. %s "+
				"`pip install prowler==%s` matches them, without what Prowler added since.", v, want, risk, want)
		case c < 0:
			return fmt.Sprintf("prowler %s is older than %s, the release Draugr's read tables come from. %s "+
				"`pip install prowler==%s` matches them.", v, want, risk, want)
		}
		return fmt.Sprintf("prowler %s is not %s, the release Draugr's read tables come from. %s "+
			"`pip install prowler==%s` matches them.", v, want, risk, want)
	}
	return ""
}

// versionTarget is the version doctor holds a found tool to: the one `draugr tools install`
// fetches for it.
type versionTarget struct {
	// version is without a leading v, and "" when there is nothing to compare against.
	version string
	// pin is the configured pin the version comes from, or nil for the version Draugr tests.
	pin *toolPin
}

// versionTargetFor resolves the version an install of binary fetches: its pin in
// draugr.config.yaml, resolved as `tools install` resolves it, or else the version Draugr tests.
func versionTargetFor(binary string, pins map[string]toolPin) versionTarget {
	if p, ok := pins[binary]; ok {
		v, ok := tools.PlannedVersion(binary, p.Version)
		if !ok {
			v = p.Version
		}
		return versionTarget{version: strings.TrimPrefix(strings.TrimSpace(v), "v"), pin: &p}
	}
	return versionTarget{version: strings.TrimPrefix(tools.PinnedVersion(binary), "v")}
}

// offTarget reports whether a found tool is not the build an install would fetch: another version
// than its target, or a Go-built tool built with a Go older than the one Draugr builds it with.
func offTarget(st tools.Status, target versionTarget) bool {
	return versionOff(st, target) || buildGoBehind(st)
}

// versionOff reports whether a found tool runs another version than its target. False when it
// matches, when there is no target, or when the version could not be read.
//
// String equality after dropping a leading v. Not an ordering: "older than tested" and "newer than
// tested" are both untested, and a comparison that ranked them would have to decide what a version
// scheme means for eight tools that do not share one.
func versionOff(st tools.Status, target versionTarget) bool {
	if !st.Found || st.Err != nil || st.Version == "" || target.version == "" {
		return false
	}
	return target.version != strings.TrimPrefix(st.Version, "v")
}

// buildGoBehind reports whether a found Go-built tool was built with a Go older than the release
// Draugr builds it with. Such a build cannot load a module that declares a newer Go, whatever its
// own version, and `-version` does not show it, because govulncheck prints the Go on PATH there.
func buildGoBehind(st tools.Status) bool {
	return st.Found && tools.GoToolchainBehind(st.Tool.Binary, st.BuildGo)
}

// offTargetTally counts the found tools off their target, each way apart: tested is those not at
// the version Draugr tests, pinned those not at a configured pin, and oldGo the Go-built tools built
// with an older Go than Draugr builds them with. A tool can be counted twice, once for its version
// and once for its Go, and tools is how many distinct tools that is.
type offTargetTally struct {
	tested, pinned, oldGo, tools int
}

// offTargetCounts tallies the found tools off their target.
func offTargetCounts(statuses []tools.Status, pins map[string]toolPin) offTargetTally {
	var c offTargetTally
	for _, st := range statuses {
		target := versionTargetFor(st.Tool.Binary, pins)
		if !offTarget(st, target) {
			continue
		}
		c.tools++
		switch {
		case !versionOff(st, target):
		case target.pin != nil:
			c.pinned++
		default:
			c.tested++
		}
		if buildGoBehind(st) {
			c.oldGo++
		}
	}
	return c
}

// offTargetPhrase counts the found tools off their target. "Installed" keeps the count apart from
// the count of tools that are not installed, which an inventory prints beside it. The first clause
// names the noun, and the ones after it give a number alone.
func offTargetPhrase(c offTargetTally) string {
	var parts []string
	subject := func(n int) string {
		if len(parts) > 0 {
			return strconv.Itoa(n)
		}
		return english.Count(n, "installed tool")
	}
	if c.tested > 0 {
		parts = append(parts, subject(c.tested)+" "+english.Choose(c.tested, "is", "are")+
			" not the version Draugr tests")
	}
	if c.pinned > 0 {
		parts = append(parts, subject(c.pinned)+" "+english.Choose(c.pinned, "is", "are")+" not at "+
			english.Choose(c.pinned, "its pinned version", "their pinned versions"))
	}
	if c.oldGo > 0 {
		parts = append(parts, subject(c.oldGo)+" "+english.Choose(c.oldGo, "is", "are")+
			" built with an older Go than Draugr builds "+english.Choose(c.oldGo, "it", "them")+" with")
	}
	return joinClauses(parts)
}

// joinClauses joins clauses as a list in a sentence: "a and b", "a, b and c".
func joinClauses(parts []string) string {
	if len(parts) < 2 {
		return strings.Join(parts, "")
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
}

// forceInstalls names what `draugr tools install --force` does for the tools off their target. It
// installs the pinned version where there is a pin and the tested one otherwise, and builds a
// Go-built tool with the Go Draugr builds it with in either case, so a tool held back by its Go
// alone is rebuilt at the version it already has.
func forceInstalls(c offTargetTally) string {
	var does string
	switch {
	case c.tested > 0 && c.pinned > 0:
		does = "installs the pinned build where there is a pin and the tested build otherwise"
	case c.pinned > 0:
		does = "installs the pinned build"
	case c.tested > 0:
		does = "installs the tested build"
	}
	switch {
	case c.oldGo == 0:
		return does
	case does == "":
		return "rebuilds " + english.Choose(c.oldGo, "it", "them")
	default:
		return does + ", and rebuilds " + english.Choose(c.oldGo, "the one", "the ones") + " built with an older Go"
	}
}

// doctorData is the state of the data each scanner in use reads, or every registered scanner's
// with no descriptor, as the tools report it from what is on disk. Nothing is downloaded.
func doctorData(ctx context.Context, reg *engine.Registry, model *saga.Model) []engine.ScannerData {
	if reg == nil {
		return nil
	}
	scanners := reg.Scanners()
	if model != nil {
		scanners = scanners[:0:0]
		for _, info := range needs.Scanners(reg, model) {
			if sc, ok := reg.Scanner(info.Name); ok {
				scanners = append(scanners, sc)
			}
		}
	}
	return engine.DataStates(ctx, scanners)
}

// writeDoctorData lists each data source in the words the scan's evidence block uses, so the two
// answers read alike, then each feed the descriptor reads. Nothing when there is neither.
func writeDoctorData(w io.Writer, data []engine.ScannerData, feedStates []exploitdata.FeedState) {
	col := tui.For(w)
	var lines []string
	for _, d := range data {
		if l := report.DataSourceState(d); l != "" {
			lines = append(lines, l)
		}
	}
	for _, f := range feedStates {
		lines = append(lines, feedLine(col, f))
	}
	if len(lines) == 0 {
		return
	}
	_, _ = fmt.Fprintf(w, "\n%s\n", doctorHeading(col, "Data"))
	for _, l := range lines {
		_, _ = fmt.Fprintf(w, "  %s\n", l)
	}
}

type descriptorReport struct {
	Path  string `json:"path"`
	Valid bool   `json:"valid"`
	Error string `json:"error,omitempty"`
}

// draugrReport is the running-vs-latest version summary shown by doctor.
type draugrReport struct {
	Version         string `json:"version"`
	Latest          string `json:"latest,omitempty"`
	UpdateAvailable bool   `json:"updateAvailable,omitempty"`
}

// draugrVersionReport reports the running version and, when latest is non-nil and reachable,
// the latest available. Best-effort: a failed/blocked check just omits Latest.
func draugrVersionReport(ctx context.Context, latest func(context.Context) (string, error)) draugrReport {
	r := draugrReport{Version: selfupdate.CurrentVersion()}
	if latest == nil {
		return r
	}
	if v, err := latest(ctx); err == nil && v != "" {
		r.Latest = v
		r.UpdateAvailable = v != r.Version
	}
	return r
}

// writeDraugrLine prints the human-readable Draugr version line.
func writeDraugrLine(w io.Writer, r draugrReport) {
	switch {
	case r.Latest == "":
		_, _ = fmt.Fprintf(w, "Draugr      %s\n\n", displayVersion(r.Version))
	case r.UpdateAvailable:
		col := tui.For(w)
		command, _ := updateCommand()
		_, _ = fmt.Fprintf(w, "Draugr      %s  %s\n\n", displayVersion(r.Version),
			col.Paint(tui.StyleAccent, fmt.Sprintf("(latest: %s. Run '%s')",
				displayVersion(r.Latest), command)))
	default:
		_, _ = fmt.Fprintf(w, "Draugr      %s  %s\n\n", displayVersion(r.Version),
			tui.For(w).Paint(tui.StyleMuted, "(up to date)"))
	}
}

// displayVersion prefixes a semver with "v"; leaves a dev build as-is.
func displayVersion(v string) string {
	if v == "" || v == "dev" {
		return "dev"
	}
	return "v" + v
}

type toolReport struct {
	Binary  string `json:"binary"`
	Found   bool   `json:"found"`
	Version string `json:"version,omitempty"`
	Path    string `json:"path,omitempty"`
	Hint    string `json:"hint,omitempty"`
	// TestedVersion is the version Draugr pins, present only when this tool is not running it and
	// draugr.config.yaml pins none. Absent means the two agree, or that there is no pin to compare
	// against, and a consumer can treat its presence as the whole answer rather than comparing two
	// strings itself.
	TestedVersion string `json:"testedVersion,omitempty"`
	// PinnedVersion is the version tools.<name>.version pins, present only when this tool is not
	// running it, on the same terms as TestedVersion. PinnedIn is the file that pins it.
	PinnedVersion string `json:"pinnedVersion,omitempty"`
	PinnedIn      string `json:"pinnedIn,omitempty"`
	// BuildGo is the Go release a Go-built tool was built with, where its build information says.
	// TestedGo is the release Draugr builds it with, present only when BuildGo is older, on the
	// same terms as TestedVersion.
	BuildGo  string `json:"buildGo,omitempty"`
	TestedGo string `json:"testedGo,omitempty"`
	// CannotWrite is the first place the tool writes as it runs that this user cannot write to,
	// which fails the scan. Hint then names every such place and what moves each.
	CannotWrite string `json:"cannotWrite,omitempty"`
	// Unwritable is every such place, in the order Hint names them, each with the variable to set,
	// so a script moves them all in one run without parsing Hint. CannotWrite stays a string for
	// readers that already take it as one.
	Unwritable []unwritableReport `json:"unwritable,omitempty"`
}

// unwritableReport is one place a tool cannot write, and the variable that moves it.
type unwritableReport struct {
	Path     string `json:"path"`
	Variable string `json:"variable"`
}

// writeDoctorJSON writes the report. missing is the count the exit code is decided on, passed in
// rather than recounted so the document and the exit code cannot disagree about one machine: a
// tool with no data is missing, and an optional tool that is absent is not.
func writeDoctorJSON(
	w io.Writer, dv draugrReport, desc *descriptorReport, statuses []tools.Status, pins map[string]toolPin,
	missing int, uncovered []string, unserved []engine.Unserved, checks []preflight.Check, policy *skald.PolicyCheck, data []engine.ScannerData,
	feedStates []exploitdata.FeedState, effects []plannedEffect,
) error {
	report := struct {
		Draugr     draugrReport      `json:"draugr"`
		Descriptor *descriptorReport `json:"descriptor,omitempty"`
		// ToolsDir is the directory `draugr tools install` writes to and every command looks in
		// before PATH: bin/ under DRAUGR_HOME, or ~/.draugr/bin.
		ToolsDir string       `json:"toolsDir,omitempty"`
		Tools    []toolReport `json:"tools"`
		Missing  int          `json:"missing"`
		// UncoveredSurfaces are what the descriptor declares that no enabled control looks at.
		// Present here because the answer a person gets and the answer a pipeline gets diverging
		// is worse than either being absent.
		UncoveredSurfaces []string `json:"uncoveredSurfaces,omitempty"`
		// Unserved are what an enabled control leaves unchecked because its scanner is off.
		Unserved []string `json:"notChecked,omitempty"`
		// Targets are the reachability checks, one per distinct target the scan would read.
		Targets []preflight.Check `json:"targets,omitempty"`
		// Policy is the organization's policy check, absent where the descriptor publishes to no
		// draugr-api server.
		Policy *skald.PolicyCheck `json:"policy,omitempty"`
		// Data is the state of each data source the scanners read, in report.json's scannerData
		// form.
		Data []skald.ScannerData `json:"data,omitempty"`
		// Feeds are the feeds the descriptor's scan reads from the cache, each with what would fail
		// the scan, where anything does.
		Feeds []feedReport `json:"feeds,omitempty"`
		// Effects are what the descriptor's scan does besides reading, each with whether the scan
		// would run it, where that needs accepting.
		Effects []plannedEffect `json:"effects,omitempty"`
	}{
		Draugr: dv, Descriptor: desc, Tools: make([]toolReport, 0, len(statuses)), Missing: missing,
		UncoveredSurfaces: uncovered, Unserved: engine.UnservedLines(unserved), Targets: checks, Policy: policy, Data: skald.ScannerDataFrom(data),
		Feeds: feedReports(feedStates), Effects: effects,
	}
	if dir, err := tools.BinDir(); err == nil {
		report.ToolsDir = dir
	}

	for _, st := range statuses {
		tr := toolReport{
			Binary: st.Tool.Binary, Found: st.Found, Version: st.Version, Path: st.Path, BuildGo: st.BuildGo,
		}
		if target := versionTargetFor(st.Tool.Binary, pins); versionOff(st, target) {
			if target.pin != nil {
				tr.PinnedVersion, tr.PinnedIn = target.version, target.pin.Path
			} else {
				tr.TestedVersion = target.version
			}
		}
		if buildGoBehind(st) {
			tr.TestedGo = tools.GoToolchain(st.Tool.Binary)
		}
		switch {
		case !st.Found:
			tr.Hint = st.Tool.InstallHint
		case st.DataChecked && !st.DataFound:
			// Present and unable to run, so the hint is how to get its data.
			tr.Hint = st.Tool.DataHint
		case len(st.Unwritable) > 0:
			tr.CannotWrite = st.Unwritable[0].Path
			tr.Hint = unwritableNotes(st.Unwritable)
			for _, u := range st.Unwritable {
				tr.Unwritable = append(tr.Unwritable, unwritableReport{Path: u.Path, Variable: unwritableVar(u)})
			}
		}
		report.Tools = append(report.Tools, tr)
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

// disclosedTo is the host each disclosing scanner tells about a target, and what it tells.
//
// Written out because an effect's detail is a sentence rather than a host, and a host is what an
// egress rule takes. TestEveryDisclosingScannerNamesItsHost holds every scanner declaring the
// disclosure effect to an entry here, so a new one cannot be missing from the list. An empty entry
// is a scanner whose disclosure goes only to the target's own registry, which the scan contacts
// anyway.
//
// Option, where set, is the scanner's option that turns the disclosure on (plugin.Effect.Option):
// for a descriptor the host is listed only where a job of the scan sets it.
var disclosedTo = map[string]struct{ Host, What, Option string }{
	"urlhaus":       {"urlhaus-api.abuse.ch", "learns each host's name", ""},
	"virustotal":    {"www.virustotal.com", "learns each host's domain", ""},
	"mend-sca":      {"$MEND_URL", "learns the dependency inventory", ""},
	"mend-licenses": {"$MEND_URL", "learns the dependency inventory", ""},
	"cosign":        {"rekor.sigstore.dev", "learns an image digest, for a signature with no inclusion proof", ""},
	"notation":      {},
	"nuclei": {"oast.*",
		"oast.pro, oast.live, oast.site, oast.online, oast.fun and oast.me learn where each out-of-band " +
			"callback came from and what it sent, unless interactsh: false", "interactsh"},
	"trivy-fs": {"repo.maven.apache.org",
		"learns each Maven dependency's coordinates, with resolveMaven: true", "resolveMaven"},
}

// optionDisclosures names the scanners whose planned jobs in a scan of model set the option that
// turns their disclosure on. A descriptor that does not plan cleanly yields what did plan; doctor
// reports the planning errors elsewhere.
func optionDisclosures(reg *engine.Registry, model *saga.Model) map[string]bool {
	planned, _ := engine.New(reg).Plan(*model)
	out := map[string]bool{}
	for _, pj := range planned {
		sc, ok := reg.Scanner(pj.Job.Scanner)
		if !ok {
			continue
		}
		for _, e := range plugin.EffectsForJob(sc.Info(), pj.Job) {
			if e.Kind == plugin.EffectDisclosure && e.Option != "" {
				out[pj.Job.Scanner] = true
			}
		}
	}
	return out
}

// scanContact is one host a scan contacts besides its own targets, and why.
type scanContact struct {
	Control, Scanner, Host, What string
}

// scanContacts lists, per control, the hosts a scan contacts besides its targets: the reference
// data each scanner fetches, and the third party a disclosing scanner tells. For a descriptor, the
// scanners its scan would run; with none, every registered scanner.
//
// Derived from the registry, because the hand-kept version of this was wrong: it named two of the
// seven data sources, and nothing about it could have said so. The test holding every scanner to
// declaring what it reads is what keeps a derived list from silently shrinking.
func scanContacts(reg *engine.Registry, model *saga.Model) []scanContact {
	var scanners []plugin.ScannerInfo
	var optioned map[string]bool
	var clouds map[string]bool
	var local map[string]bool
	if model == nil {
		for _, s := range reg.Scanners() {
			scanners = append(scanners, s.Info())
		}
	} else {
		scanners = needs.Scanners(reg, model)
		optioned = optionDisclosures(reg, model)
		local = ownData(reg, model)
		clouds = declaredClouds(model)
	}
	var rows []scanContact
	for _, info := range scanners {
		for _, control := range info.Controls {
			for _, d := range info.Data {
				if local[info.Name] {
					break
				}
				if clouds != nil && len(d.Providers) > 0 && !slices.ContainsFunc(d.Providers, func(p string) bool { return clouds[p] }) {
					continue
				}
				when := "before the scan"
				switch {
				case d.PerScan:
					when = "every scan"
				case d.OnFirstUse:
					when = "once per run, during the scan"
				}
				for _, host := range d.Hosts {
					rows = append(rows, scanContact{control, info.Name, host, d.Name + " · " + when})
				}
			}
			if to := disclosedTo[info.Name]; to.Host != "" && (to.Option == "" || model == nil || optioned[info.Name]) {
				rows = append(rows, scanContact{control, info.Name, to.Host, to.What})
			}
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Control != b.Control {
			return a.Control < b.Control
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.What != b.What {
			return a.What < b.What
		}
		return a.Scanner < b.Scanner
	})
	return rows
}

// ownData names the scanners whose every planned job in a scan of model reads a copy of its data the
// descriptor names, so the scan fetches none.
func ownData(reg *engine.Registry, model *saga.Model) map[string]bool {
	planned, _ := engine.New(reg).Plan(*model)
	own := map[string]bool{}
	for _, pj := range planned {
		sc, ok := reg.Scanner(pj.Job.Scanner)
		if !ok {
			continue
		}
		local, ok := sc.(plugin.LocalDataReader)
		if !ok {
			continue
		}
		before, seen := own[pj.Job.Scanner]
		own[pj.Job.Scanner] = local.ReadsLocalData(pj.Job.Config) && (before || !seen)
	}
	return own
}

// declaredClouds is the providers of the accounts the descriptor's components run in, which are the
// clouds its scan contacts. An account declared and used by no component is not scanned, so its
// cloud adds no host.
func declaredClouds(model *saga.Model) map[string]bool {
	out := map[string]bool{}
	for i := range model.Components {
		for _, ref := range model.Components[i].Cloud {
			if a, ok := model.Accounts[ref.Account]; ok {
				out[string(a.Provider)] = true
			}
		}
	}
	return out
}

// withoutScanner drops the scanner from each row and the duplicates that leaves: four
// Trivy-backed scanners read one database, and a reader writing a firewall rule wants one row.
func withoutScanner(rows []scanContact) []scanContact {
	var out []scanContact
	for _, r := range rows {
		r.Scanner = ""
		if n := len(out); n > 0 && out[n-1] == r {
			continue
		}
		out = append(out, r)
	}
	return out
}

// doctorHeading names a section the way a scan report names one.
//
// The same shape rather than a second one. A reader meets `CONTROLS` and `SIGNALS` in a report and
// `Network` here, and two casings for one idea is a thing to learn twice; whichever is right, one
// of them is the product's.
func doctorHeading(col tui.Painter, name string) string {
	return col.Paint(tui.StyleMuted, strings.ToUpper(name))
}

// writeNetworkCalls lists, per control, what a scan contacts besides its targets.
//
// Shown always rather than only under --offline. Someone deciding whether Draugr can run in
// their environment is asking this before they have a reason to pass the flag, and a list that
// appears only once you already know to ask for it answers the wrong question.
//
// Only the scan. The commands that fetch something say so in their names, tools install, feeds
// update, self-update, and a scan contacting the targets it was given needs no line either.
func writeNetworkCalls(w io.Writer, reg *engine.Registry, model *saga.Model) {
	if reg == nil {
		return
	}
	rows := scanContacts(reg, model)
	col := tui.For(w)
	_, _ = fmt.Fprintf(w, "\n%s  %s\n", doctorHeading(col, "Network"),
		col.Paint(tui.StyleMuted, networkHeading()))
	if len(rows) == 0 {
		// Said rather than left as an empty heading, which reads as a list that failed to print.
		_, _ = fmt.Fprintf(w, "  draugr scan  %s\n", col.Paint(tui.StyleMuted, "(contacts only its targets)"))
		return
	}
	_, _ = fmt.Fprintf(w, "  draugr scan\n")
	writeContactList(w, col, withoutScanner(rows))
}

// writeContactList prints rows under their control, the control named once.
func writeContactList(w io.Writer, col tui.Painter, rows []scanContact) {
	cw, hw := 0, 0
	for _, r := range rows {
		cw, hw = max(cw, len(r.Control)), max(hw, len(r.Host))
	}
	prev := ""
	for _, r := range rows {
		control := r.Control
		if control == prev {
			control = ""
		}
		prev = r.Control
		_, _ = fmt.Fprintf(w, "    %-*s  %-*s  %s\n", cw, control, hw, r.Host, col.Paint(tui.StyleMuted, r.What))
	}
}

// networkHeading says whether the calls below are live or suppressed.
func networkHeading() string {
	if netpolicy.Offline() {
		return "(offline: none of these will happen)"
	}
	return "(besides its targets · --offline stops all of it)"
}

// missingToolsAdvice counts what is missing and suggests `tools install` only when it could
// actually help.
//
// Some scanners are execed and never fetched, retire.js publishes to npm, the Mend CLI is
// proprietary. And telling somebody to run a command that will not find their tool is worse
// advice than none: they run it, it succeeds, and the thing is still missing.
func missingToolsAdvice(statuses []tools.Status) string {
	installable := tools.Installable()
	var missing, fetchable int
	for _, st := range statuses {
		if st.Tool.Optional || (st.Found && (!st.DataChecked || st.DataFound)) {
			continue
		}
		missing++
		if slices.Contains(installable, st.Tool.Binary) {
			fetchable++
		}
	}
	// The remedy first, because it is what somebody does next, and only then where the rest come
	// from. A column has a name; "above" is a position, and a reflow is the first thing that moves
	// it.
	if fetchable == missing {
		return fmt.Sprintf("%s missing. Run `draugr tools install`.", english.Count(missing, "required tool"))
	}
	if fetchable > 0 {
		return fmt.Sprintf("%s missing. Run `draugr tools install` for %d of them; the Notes "+
			"column says where the rest come from.", english.Count(missing, "required tool"), fetchable)
	}
	return fmt.Sprintf("%s missing. The Notes column says where each one comes from.",
		english.Count(missing, "required tool"))
}

// installAdvice says how to get one missing tool, preferring the command Draugr can run.
//
// The row beside a tool's name is where somebody reads what to do about it, and a bare upstream
// URL was printed there even for tools `draugr tools install` fetches. Following it gets whatever
// version the internet offers, where the command gets the pinned release with its SHA-256 checked,
// which is the difference `tools install` exists to make. The summary line under the table already
// named the command, so one screen gave two answers and the wrong one sat closer to the question.
//
// Only a bare URL is replaced. Several hints carry a prerequisite the command does not remove:
// kube-bench needs its cfg/ directory beside the binary or every run dies, retire.js needs a Node
// runtime, govulncheck needs a Go toolchain. A hint with prose in it is doing work, and swapping
// it for the command would drop the half a reader is about to need.
func installAdvice(t tools.Tool) string {
	if isBareURL(t.InstallHint) && slices.Contains(tools.Installable(), t.Binary) {
		return "draugr tools install " + t.Binary
	}
	return t.InstallHint
}

// isBareURL reports whether a hint is a link and nothing else, which is a hint carrying no
// prerequisite and therefore one the install command can replace outright.
func isBareURL(hint string) bool {
	return strings.HasPrefix(hint, "http") && !strings.ContainsAny(hint, " ,")
}

// failsOnNotChecked reports whether the descriptor's gate fails a scan on a declared surface no
// enabled control looks at.
func failsOnNotChecked(model *saga.Model) bool {
	return model != nil && model.Config.Gate != nil &&
		slices.Contains(model.Config.Gate.FailOnCaveats, saga.CaveatNotChecked)
}

// unwritableNote is a can't-write row's note: the place, and what to change. DRAUGR_HOME moves
// every tool's place at once, so it is the advice unless the tool's own variable was set to the
// place by somebody other than Draugr, in which case that variable is what to change.
func unwritableNote(u tools.Unwritable) string {
	if u.Named {
		return fmt.Sprintf("can't write %s, which %s names", u.Path, u.Var)
	}
	return fmt.Sprintf("can't write %s · set %s to a writable directory", u.Path, unwritableVar(u))
}

// unwritableVar is the variable to set so the tool writes somewhere else: its own where somebody
// set it or DRAUGR_HOME does not move the place, and DRAUGR_HOME otherwise.
func unwritableVar(u tools.Unwritable) string {
	if u.Named || u.Stays {
		return u.Var
	}
	return draugrhome.EnvVar
}

// unwritableNotes is a can't-write row's note for every place the tool cannot write, each with
// what to change, so a user fixing one does not learn of the next only on the next run.
func unwritableNotes(us []tools.Unwritable) string {
	notes := make([]string, len(us))
	for i, u := range us {
		notes[i] = unwritableNote(u)
	}
	return strings.Join(notes, "; ")
}

// unwritableAdvice is the verdict when tools cannot write where they keep their data. DRAUGR_HOME is
// the advice where it moves every place that failed; Go's caches stay where Go's own settings put
// them, so a failure there is answered by the variable its row names.
func unwritableAdvice(statuses []tools.Status) string {
	n, stays := 0, 0
	vars := map[string]bool{}
	for _, st := range statuses {
		if len(st.Unwritable) == 0 || st.Tool.Optional {
			continue
		}
		n++
		if !slices.ContainsFunc(st.Unwritable, func(u tools.Unwritable) bool { return !u.Stays }) {
			stays++
		}
		for _, u := range st.Unwritable {
			vars[u.Var] = true
		}
	}
	lead := fmt.Sprintf("%s can't write where %s %s data, so a scan using %s would fail.",
		english.Count(n, "tool"), english.Choose(n, "it keeps", "they keep"), english.Choose(n, "its", "their"),
		english.Choose(n, "it", "them"))
	switch stays {
	case 0:
		return lead + " Set DRAUGR_HOME to a directory this user can write to, and what the tools write " +
			"goes there; the Notes column names each place."
	case n:
		if len(vars) > 1 {
			return lead + " Set each variable the Notes column names to a directory this user can write to."
		}
		return lead + " Set the variable the Notes column names to a directory this user can write to."
	default:
		return lead + " Set the variable each row of the Notes column names to a directory this user " +
			"can write to."
	}
}
