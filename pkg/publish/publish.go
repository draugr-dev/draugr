// Package publish delivers rendered reports (report.Artifact) to destinations. A Publisher is
// the "where" of reporting, separate from the Reporter (the "what", pkg/report). So a scan can
// render several formats once and deliver them to several destinations.
//
// Each publisher is configured from a saga.PublisherConfig and named by its kind; Kinds lists
// the built-in set.
package publish

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"

	"github.com/draugr-dev/draugr/internal/netpolicy"
	"github.com/draugr-dev/draugr/pkg/report"
	"github.com/draugr-dev/draugr/pkg/saga"
)

// Publisher delivers rendered report artifacts to one destination.
type Publisher interface {
	// Kind is the publisher's config selector, e.g. "file".
	Kind() string
	// Publish delivers the artifacts. A publisher may use only the artifacts it cares about
	// (e.g. a code-scanning publisher would take the SARIF one), ignoring the rest.
	Publish(ctx context.Context, artifacts []report.Artifact) error
}

// RunPublisher is a Publisher whose delivery depends on the run itself, not only on what was
// rendered from it. An issue publisher is one: whether to open, update or close an item follows the
// gate, and what the item lists follows the findings.
//
// Run calls PublishRun in place of Publish when the built publisher implements it.
type RunPublisher interface {
	Publisher
	// PublishRun delivers from the run's data, with the same artifacts Publish would receive.
	PublishRun(ctx context.Context, data report.Data, artifacts []report.Artifact) error
}

// builders maps a config kind to a constructor that validates the config and returns a
// Publisher. Registering here keeps the set of built-in publishers in one place.
var builders = map[string]func(saga.PublisherConfig) (Publisher, error){
	"file":              newFilePublisher,
	"github":            newGithubPublisher,
	"github-pr-comment": newGithubPRCommentPublisher,
	"github-issue":      newGithubIssuePublisher,
	"azure-pr-comment":  newAzurePRCommentPublisher,
	"azure-work-item":   newAzureWorkItemPublisher,
	"gitlab-mr-comment": newGitLabMRCommentPublisher,
	"gitlab-issue":      newGitLabIssuePublisher,
	"draugr-api":        newDraugrAPIPublisher,
}

// For resolves a configured publisher, validating its kind and required fields. The constructor
// is given only the fields its kind reads (see reads).
func For(cfg saga.PublisherConfig) (Publisher, error) {
	build, ok := builders[cfg.Kind]
	if !ok {
		return nil, fmt.Errorf("unknown publisher kind %q (available: %v)", cfg.Kind, Kinds())
	}
	return build(only(cfg))
}

// rendered names the report formats a publisher produces for itself.
//
// A destination that can only deliver one thing knows what that thing is. Asking an author to
// declare it as well is boilerplate that can only be got wrong: the publisher cannot work without
// it, nothing else decides it, and a descriptor that omits it is a descriptor that does not run.
// So `kind: draugr-api` is a complete destination, and the formats it posts are its business.
//
// `file` is the exception and the reason the list has an empty entry rather than no entry: a
// directory has no inherent format, so what goes in it is the author's choice and has to be
// written down.
//
// TestEveryPublisherSaysWhatItRenders holds this to the builders, so a publisher added without an
// entry fails rather than silently rendering nothing.
var rendered = map[string][]string{
	// Writes whatever it is handed, and has no format of its own.
	"file":              nil,
	"github":            {"sarif"},
	"github-pr-comment": {"markdown"},
	// The body is built from the run rather than from a rendered report.
	"github-issue":      nil,
	"azure-pr-comment":  {"markdown"},
	"azure-work-item":   nil,
	"gitlab-mr-comment": {"markdown"},
	"gitlab-issue":      nil,
	// The report carries the verdict and the findings carry the evidence, and the plane stores
	// both, so neither alone is a run it can show anybody.
	"draugr-api": {"json", "sarif"},
}

// Renders returns the formats kind produces for itself, nil for a kind with none and for one this
// build does not have.
func Renders(kind string) []string { return rendered[kind] }

// distinguishes names the field that makes a second entry of a kind a second destination.
//
// A list of publishers can hold one kind twice on purpose: two directories, two servers, two
// comments under different markers. It can also hold one kind twice by mistake, and the two are
// written identically. The field named here is what tells them apart, so a descriptor can be
// refused when it does not differ in the one place that would make a difference.
//
// TestEveryPublisherSaysWhatDistinguishesIt holds this to the builders, so a publisher added
// without an entry fails rather than quietly getting no check.
var distinguishes = map[string]string{
	"file":              "dir",
	"github":            "repo",
	"github-pr-comment": "marker",
	// Two entries on one repository keep separate items when their selection or split differs,
	// because those are what the marker is built from.
	"github-issue":      "repo, select and split",
	"azure-pr-comment":  "marker",
	"azure-work-item":   "project, select and split",
	"gitlab-mr-comment": "marker",
	"gitlab-issue":      "repo, select and split",
	"draugr-api":        "url",
}

// Distinguishes returns the field that makes a second entry of kind a second destination, empty
// for a kind this build does not have.
func Distinguishes(kind string) string { return distinguishes[kind] }

// DistinguishingValue returns what cfg wrote in the field that tells two entries of its kind
// apart.
//
// What the descriptor wrote, not what it resolves to. `repo`, `pr` and `url` all default from the
// environment, so two entries that write nothing are the same entry twice however they resolve,
// and that is the case worth catching.
func DistinguishingValue(cfg saga.PublisherConfig) string {
	switch distinguishes[cfg.Kind] {
	case "dir":
		return cfg.Dir
	case "repo":
		return cfg.Repo
	case "marker":
		return cfg.Marker
	case "url":
		return cfg.URL
	case "repo, select and split":
		return cfg.Repo + "\x00" + issueKey(cfg)
	case "project, select and split":
		return cfg.Org + "\x00" + cfg.Project + "\x00" + issueKey(cfg)
	}
	return ""
}

// local names the publishers whose destination is this machine. Every other kind sends the report
// to a service somebody else operates, which is a delivery a person may want to approve before it
// happens rather than read about afterwards.
//
// A map of every kind rather than a list of the local ones, so TestEveryPublisherSaysWhereItDelivers
// can refuse a publisher added without an answer. The unsafe default for a missing entry is "local",
// and a new publisher is far more likely to post somewhere than to write a directory.
var local = map[string]bool{
	"file":              true,
	"github":            false,
	"github-pr-comment": false,
	"github-issue":      false,
	"azure-pr-comment":  false,
	"azure-work-item":   false,
	"gitlab-mr-comment": false,
	"gitlab-issue":      false,
	"draugr-api":        false,
}

// Local reports whether kind delivers to this machine. A kind this build does not have is not
// local.
func Local(kind string) bool { return local[kind] }

// HeldOffline splits publishers into the ones that deliver offline, those whose destination is
// this machine, and a line naming each of the others. Online it keeps them all. A destination off
// this machine is not a target the descriptor scans, so offline the report is not sent there,
// whatever the descriptor asks, and the run's verdict and exit status do not change for it.
func HeldOffline(publishers []saga.PublisherConfig) (deliver []saga.PublisherConfig, held []string) {
	if !netpolicy.Offline() {
		return publishers, nil
	}
	for _, cfg := range publishers {
		if Local(cfg.Kind) {
			deliver = append(deliver, cfg)
			continue
		}
		held = append(held, Destination(cfg))
	}
	return deliver, held
}

// Destination names where cfg delivers, in the words the descriptor used: its kind, and the
// directory, repository, server or project it names. A publisher whose destination comes from the
// environment, a pull request's comment, is named by its kind alone.
func Destination(cfg saga.PublisherConfig) string {
	for _, where := range []string{cfg.Dir, cfg.Repo, cfg.URL, strings.Trim(cfg.Org+"/"+cfg.Project, "/")} {
		if where != "" {
			return cfg.Kind + ": " + where
		}
	}
	return cfg.Kind
}

// Kinds lists the available publisher kinds, sorted.
func Kinds() []string {
	out := make([]string, 0, len(builders))
	for k := range builders {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Run renders each configured report format once, then delivers every rendered artifact to
// every configured publisher. It returns the first error encountered; a publisher that fails
// does not prevent the others from being attempted.
func Run(ctx context.Context, publishers []saga.PublisherConfig, data report.Data) error {
	return deliverAll(ctx, publishers, data, deliverTo)
}

// logHeld says that offline kept a delivery on this machine.
func logHeld(where, hint string) {
	slog.Warn("not delivered: offline", "to", where, "because", netpolicy.Because(), "hint", hint)
}

// Deliver sends artifacts a command rendered itself to one publisher, as `draugr diff --publish` does.
//
// Offline holds it, as it holds a descriptor's. A publisher with nothing to do here says so whether or
// not this is CI, because somebody asked for this delivery by name, and a job whose variables are
// missing would otherwise read as one that posted.
func Deliver(ctx context.Context, cfg saga.PublisherConfig, artifacts []report.Artifact) error {
	deliver, held := HeldOffline([]saga.PublisherConfig{cfg})
	for _, where := range held {
		logHeld(where, "run online to deliver it")
	}
	if len(deliver) == 0 {
		return nil
	}
	p, err := For(cfg)
	if err != nil {
		return err
	}
	if skip, ok := p.(skipPublisher); ok {
		slog.InfoContext(ctx, "not delivered", "to", skip.kind, "because", skip.reason)
		return nil
	}
	return p.Publish(ctx, artifacts)
}

// sender hands one built publisher what was rendered for it.
type sender func(ctx context.Context, p Publisher, data report.Data, artifacts []report.Artifact) error

// deliverAll is Run with the last step chosen by the caller: rendering is shared, and Judge reads
// the server's answer where Run needs only whether delivery succeeded.
func deliverAll(ctx context.Context, publishers []saga.PublisherConfig, data report.Data, send sender) error {
	publishers, held := HeldOffline(publishers)
	for _, where := range held {
		logHeld(where, "scan online to deliver it, or add a file publisher to keep the reports for later")
	}
	if len(publishers) == 0 {
		return nil
	}
	// Publishers that stand aside are reported once per reason, after every publisher has had its
	// turn, rather than once each as they go.
	ctx, skipped := collectSkips(ctx)
	defer skipped.log()

	// A publisher delivers the record, so it gets the whole record. --min-priority narrows what
	// this invocation shows you; it must not narrow what is filed.
	//
	// This matters most for code scanning, where GitHub resolves any alert absent from an upload as
	// fixed, so publishing a filtered report would quietly close real findings, and the filtering
	// would be invisible in the place it did the damage. Said out loud rather than dropped silently,
	// because a flag that does nothing is the thing this exists to prevent.
	if data.MinPriority != "" {
		slog.Info("publishers ignore --min-priority",
			"reason", "an upload missing findings resolves them as fixed",
			"minPriority", data.MinPriority)
		data.MinPriority = ""
	}
	// The same for --view verdict, which keeps findings out of the log and not out of the record.
	data = data.Filed()

	// Build what can be built and deliver it, rather than returning on the first format that fails.
	// One unrenderable format used to cost every report from the run, a scan that took four minutes
	// produced nothing, because of something a descriptor check catches in milliseconds. The
	// publisher loop below has always tolerated one destination failing; this is the same reasoning
	// applied one step earlier.
	//
	// Rendered once per distinct report, however many destinations ask for it. Two publishers
	// wanting markdown is one document delivered twice, not one rendered twice, which is what
	// separating the "what" from the "where" is worth keeping internally even now that the
	// descriptor states them together.
	built := map[string]report.Artifact{}
	var buildErrs []error
	render := func(r saga.ReportConfig) (report.Artifact, bool) {
		id := reportKey(r)
		if a, done := built[id]; done {
			return a, a.Format != ""
		}
		a, err := report.Build(r, data)
		if err != nil {
			buildErrs = append(buildErrs, err)
			built[id] = report.Artifact{} // remembered, so one bad format is reported once
			return report.Artifact{}, false
		}
		built[id] = a
		return a, true
	}

	// SBOMs are already rendered by the time a run finishes, so they are appended rather than
	// built from data. That is also why "sbom" is not a --format: a run produces one document
	// per target, and a format that writes N files has no sensible meaning on stdout.
	sboms := report.SBOMArtifacts(data.Run.SBOMs)

	// A destination that fails does not stop the others, and a format that will not render does
	// not stop the destinations that wanted something else. Both are collected and reported
	// together at the end, because a scan that took four minutes and produced nothing, over
	// something a descriptor check catches in milliseconds, is the worse outcome.
	var failures []error
	for _, cfg := range publishers {
		p, err := For(cfg)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		want := wanted(cfg)

		deliver := make([]report.Artifact, 0, len(want)+len(sboms))
		seen := map[string]bool{}
		for _, r := range want {
			// A format named again with nothing to tell the two apart is one report, not two.
			if r.Format != "" && seen[r.Format] && r.MinPriority == "" && r.Filename == "" {
				continue
			}
			a, ok := render(r)
			if !ok {
				continue
			}
			seen[r.Format] = true
			deliver = append(deliver, a)
		}
		// The SBOMs are the run's own documents rather than a rendered format, so they follow
		// whoever is taking files. Only the file publisher writes them, and it ignores what it
		// cannot use.
		deliver = append(deliver, sboms...)
		if err := send(ctx, p, data, deliver); err != nil {
			failures = append(failures, fmt.Errorf("publisher %q: %w", cfg.Kind, err))
		}
	}
	// Rendering failures first: a destination that delivered nothing usually did so because the
	// thing it was to deliver could not be built, and naming the delivery ahead of the cause sends
	// a reader to the wrong half.
	return errors.Join(append(buildErrs, failures...)...)
}

// wanted lists the reports a publisher is delivered: what its kind renders for itself, then what the
// descriptor adds.
//
// An entry for a format the kind renders for itself replaces it, because the entry is how a
// descriptor narrows that report. A destination that delivers one document takes the first it can
// use, so a complete report listed ahead of the narrowed one would be the one delivered, and the
// descriptor's band would change nothing and say nothing.
func wanted(cfg saga.PublisherConfig) []saga.ReportConfig {
	want := make([]saga.ReportConfig, 0, len(cfg.Reports)+2)
	for _, format := range rendered[cfg.Kind] {
		if !slices.ContainsFunc(cfg.Reports, func(r saga.ReportConfig) bool { return replaces(r.Format, format) }) {
			want = append(want, saga.ReportConfig{Format: format})
		}
	}
	return append(want, cfg.Reports...)
}

// replaces reports whether a descriptor's report stands in for one a publisher renders for itself. A
// template does for markdown, because a comment is one body of text and either can be it.
func replaces(format, own string) bool {
	return format == own || own == "markdown" && format == "template"
}

// deliverTo hands a publisher its artifacts, and the run as well when it asks for one.
func deliverTo(ctx context.Context, p Publisher, data report.Data, artifacts []report.Artifact) error {
	if rp, ok := p.(RunPublisher); ok {
		return rp.PublishRun(ctx, data, artifacts)
	}
	return p.Publish(ctx, artifacts)
}

// reportKey identifies a report by everything that changes what it renders, so two destinations
// asking for the same document share one render and two asking for different ones do not.
func reportKey(r saga.ReportConfig) string {
	return strings.Join([]string{r.Format, r.Template, r.TemplateFile, r.MinPriority, r.Filename}, "\x00")
}

// DiffMarker identifies the sticky comment `draugr diff --publish` maintains.
//
// Exported so the diff command asks for it by name rather than restating the string. It is
// deliberately not the marker a Saga's PR-comment publisher uses: a run that posts both a report
// and a delta wants two comments, not one that overwrites the other.
const DiffMarker = defaultDiffPRMarker

// ReportMarker identifies the sticky comment a Saga's PR-comment publisher maintains.
const ReportMarker = defaultPRMarker
