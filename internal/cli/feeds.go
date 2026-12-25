package cli

import (
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/draugr-dev/draugr/internal/exploitdata"
	"github.com/draugr-dev/draugr/internal/feeds"
	"github.com/draugr-dev/draugr/internal/netpolicy"

	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/pkg/tui"
)

// fetchFeed is feeds.Fetch, indirected so tests can exercise the command without a network.
var fetchFeed = feeds.Fetch

func newFeedsCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "feeds",
		Short: "Manage the datasets a scan reads from ~/.draugr/feeds",
		Long: "Fetch and inspect the cached datasets a scan reads:\n\n" +
			"  kev       CISA's catalog of vulnerabilities exploited in the wild\n" +
			"  epss      FIRST's scores for the likelihood of exploitation\n" +
			"  govulndb  the Go vulnerability database, read by govulncheck\n" +
			"  osv-npm, osv-pypi, osv-crates.io, osv-go\n" +
			"            OSV.dev's advisories for one ecosystem, read to find the CVE of a finding\n" +
			"            with an advisory id and no CVE, for each ecosystem\n" +
			"            config.exploitability.advisories names\n" +
			"  debian-tracker\n" +
			"            Debian's security tracker and security-support lists, read for the flaws\n" +
			"            Debian rates unimportant, where config.exploitability.debianTracker is set\n\n" +
			"A scan reads the cache, and fetches on its own in two cases only:\n\n" +
			"  kev, epss  when --kev, --epss or config.exploitability says auto and the copy is\n" +
			"             missing or older than its maximum age, and the osv- feeds the descriptor\n" +
			"             names with them; debian-tracker the same, when debianTracker says auto\n" +
			"  govulndb   online, when a copy this command fetched is too old or fails its checks;\n" +
			"             a machine with no copy is not given one\n\n" +
			"Anything else waits for this command.",
	}
	cmd.AddCommand(newFeedsUpdateCommand())
	cmd.AddCommand(newFeedsStatusCommand())
	return cmd
}

func newFeedsUpdateCommand() *cobra.Command {
	var force bool
	var sagaPath string
	cmd := &cobra.Command{
		Use:   "update [kev|epss|govulndb|debian-tracker|osv-<ecosystem>]",
		Short: "Fetch the datasets into ~/.draugr/feeds",
		Long: "Download CISA's KEV catalog, FIRST's EPSS scores and the Go vulnerability database\n" +
			"into ~/.draugr/feeds, where a scan reads them without touching the network. With no\n" +
			"arguments, fetches kev, epss and govulndb, the OSV.dev advisories of each ecosystem the\n" +
			"descriptor --saga names in config.exploitability.advisories, and debian-tracker where it\n" +
			"sets config.exploitability.debianTracker. Name an osv- feed or debian-tracker to fetch it\n" +
			"without a descriptor: osv-npm, osv-pypi, osv-crates.io or osv-go.\n\n" +
			"A cached copy is current for 24h, or for config.exploitability.maxAge in the\n" +
			"descriptor --saga names.\n\n" +
			"In CI, run it as its own step so a feed outage surfaces there rather than during a scan.\n" +
			"A fetch that fails keeps the cached copy and says how old it is; with nothing cached\n" +
			"there is no answer to keep, and it fails.",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			dir, err := feeds.Dir()
			if err != nil {
				return err
			}
			limit, err := resolveFeedLimit(sagaPath, "feeds update --saga")
			if err != nil {
				return err
			}
			names, err := feedNames(args)
			if err != nil {
				return err
			}
			if len(args) == 0 {
				names = append(names, limit.advisories...)
				if limit.debian {
					names = append(names, feeds.DebianTracker)
				}
			}
			return updateFeeds(cmd, dir, names, force, limit)
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "fetch even if the cached copy is current")
	cmd.Flags().StringVar(&sagaPath, "saga", "",
		"descriptor, or directory holding one, to read config.exploitability.maxAge and advisories from")
	return cmd
}

// updateFeeds fetches each named feed, reporting as it goes.
//
// A fetch that fails with nothing cached is returned rather than collected: every feed is optional
// to use and none substitutes for another, so the first failure is the
// whole answer. Continuing would report a partial success that the next scan cannot distinguish
// from a full one.
//
// A fetch that fails with a copy already on disk is different, and does not fail. This step exists
// so a scan cannot rank everything as though nothing were exploited; a cached catalog does not
// do that. It ranks on data of a known age, the report says how old, and blocking a pipeline on
// somebody else's outage buys nothing when the answer is already here.
func updateFeeds(cmd *cobra.Command, dir string, names []feeds.Name, force bool, limit feedLimit) error {
	out := cmd.OutOrStdout()
	cached := feeds.Load(dir)
	now := time.Now()

	if netpolicy.Offline() {
		// Every name would be fetched, so name them all rather than stopping at the first.
		urls := make([]string, 0, len(names))
		for _, n := range names {
			urls = append(urls, feeds.URL(n))
		}
		return netpolicy.Refuse("feeds update", strings.Join(urls, "\n                        "))
	}

	w := 8
	for _, n := range names {
		w = max(w, len(n))
	}
	for _, n := range names {
		if rec, ok := cached[n]; ok && !force && !rec.Stale(now, limit.maxAge) {
			_, _ = fmt.Fprintf(out, "%-*s current (%s old) · --force to fetch anyway\n", w, n, feeds.HumanAge(rec.Age(now)))
			continue
		}
		_, _ = fmt.Fprintf(out, "%-*s fetching %s…\n", w, n, feeds.URL(n))
		rec, err := fetchFeed(cmd.Context(), dir, n, nil)
		if err != nil {
			// A copy on disk is worth more than a failed run. The reason this step exists is to stop a scan
			// ranking everything as though nothing were exploited. And a cached catalog does not do that:
			// it ranks on data of a stated age, which the report then carries. Refusing here would block a
			// pipeline on somebody else's outage while the answer sat on disk.
			prev, cachedOK := cached[n]
			if !cachedOK {
				return err
			}
			_, _ = fmt.Fprintf(out, "%-*s kept the cached copy (%s old): %v\n", w, n, feeds.HumanAge(prev.Age(now)), err)
			// Warned as well as printed, because the line above is one of several on a step
			// nobody reads when it succeeds, and this is the run where the ranking is older than
			// the operator thinks.
			slog.WarnContext(cmd.Context(), "feed not refreshed, scanning on the cached copy",
				"feed", string(n), "age", feeds.HumanAge(prev.Age(now)), "error", err.Error())
			continue
		}
		_, _ = fmt.Fprintf(out, "%-*s %s (%s)\n", w, n, feeds.Path(dir, n), feeds.HumanBytes(rec.Bytes))
	}
	_, _ = fmt.Fprintf(out, "\n%s\n", limit.line())
	return nil
}

func newFeedsStatusCommand() *cobra.Command {
	var sagaPath string
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show what is cached, how old it is, and where it came from",
		Long: "List the cached datasets with their age, size, source and digest.\n\n" +
			"A copy is stale once it is older than 24h, or than config.exploitability.maxAge in\n" +
			"the descriptor --saga names.\n\n" +
			"EPSS is republished daily. A stale KEV or EPSS copy still scans and ranks findings on\n" +
			"old data. A scan fetches a stale govulndb copy again before it runs. When that fails,\n" +
			"govulncheck queries vuln.go.dev instead, and with --offline the control reports an error.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir, err := feeds.Dir()
			if err != nil {
				return err
			}
			limit, err := resolveFeedLimit(sagaPath, "feeds status --saga")
			if err != nil {
				return err
			}
			feedsStatus(cmd.OutOrStdout(), dir, time.Now(), limit)
			return nil
		},
	}
	cmd.Flags().StringVar(&sagaPath, "saga", "",
		"descriptor, or directory holding one, to read config.exploitability.maxAge and advisories from")
	return cmd
}

// feedLimit is the age past which a cached feed is stale, and the setting that chose it.
type feedLimit struct {
	maxAge time.Duration
	// path is the descriptor --saga named, empty without the flag. written is its
	// config.exploitability.maxAge as written, empty when it sets none.
	path, written string
	// advisories are the OSV.dev feeds the descriptor's config.exploitability.advisories names.
	advisories []feeds.Name
	// debian says the descriptor sets config.exploitability.debianTracker.
	debian bool
}

// defaultFeedLimit is the limit a scan applies when no descriptor sets
// config.exploitability.maxAge.
func defaultFeedLimit() feedLimit {
	return feedLimit{maxAge: exploitdata.FromDescriptor(nil, exploitdata.DefaultThreshold).MaxAge}
}

// resolveFeedLimit is the limit a scan of the descriptor --saga names applies to the feed cache,
// or the default without the flag.
//
// The descriptor goes through exploitdata.FromDescriptor, which is where a scan's `auto` gets its
// limit, so `feeds status` and `feeds update` cannot call a copy current that the same scan would
// refetch, or the reverse.
//
// Only a descriptor somebody names is read. The cache belongs to the machine, and loading a
// descriptor resolves its variables and fetches its remote fragments, so reading whichever one
// the working directory holds would make a cache command depend on the project it ran in, and
// fail where that project's variables or git access are missing.
func resolveFeedLimit(sagaPath, cmdName string) (feedLimit, error) {
	if sagaPath == "" {
		return defaultFeedLimit(), nil
	}
	path, found, err := resolveDescriptor(sagaPath, cmdName)
	if err != nil {
		return feedLimit{}, err
	}
	if !found {
		return feedLimit{}, fmt.Errorf("--saga: no *.saga.yaml in %s. Name a descriptor file, or a directory that holds one", sagaPath)
	}
	model, err := loadSaga(path)
	if err != nil {
		return feedLimit{}, err
	}
	cfg := model.Config.Exploitability
	limit := feedLimit{maxAge: exploitdata.FromDescriptor(cfg, exploitdata.DefaultThreshold).MaxAge, path: path}
	if cfg != nil && cfg.MaxAge != "" {
		limit.written = cfg.MaxAge
	}
	if cfg != nil {
		for _, eco := range cfg.Advisories {
			limit.advisories = append(limit.advisories, feeds.Ecosystems[string(eco)])
		}
		limit.debian = cfg.DebianTracker != ""
	}
	return limit, nil
}

// line states the limit and where it came from. It is always printed, because which rule decided
// "stale" is the question a reader of the ages has.
func (l feedLimit) line() string {
	switch {
	case l.path == "":
		return fmt.Sprintf("Stale after %s · default · --saga applies a descriptor's config.exploitability.maxAge",
			feeds.ShortDuration(l.maxAge))
	case l.written == "":
		return fmt.Sprintf("Stale after %s · default · %s sets no config.exploitability.maxAge",
			feeds.ShortDuration(l.maxAge), l.path)
	case l.maxAge <= 0:
		return fmt.Sprintf("Never stale · config.exploitability.maxAge in %s", l.path)
	}
	return fmt.Sprintf("Stale after %s · config.exploitability.maxAge in %s", l.written, l.path)
}

// feedsStatus writes the cache report. It never fails: an empty cache is a legitimate state and
// the answer to "what have I got" is "nothing yet", not an error.
func feedsStatus(out io.Writer, dir string, now time.Time, limit feedLimit) {
	cached := feeds.Load(dir)
	listed := statusFeeds(cached, limit)
	w := nameWidth(listed)

	_, _ = fmt.Fprintf(out, "%-*s %-22s %-14s %-10s %s\n", w, "FEED", "FETCHED", "AGE", "SIZE", "DIGEST")
	var missing, stale []feeds.Name
	for _, n := range listed {
		rec, ok := cached[n]
		if !ok {
			missing = append(missing, n)
			_, _ = fmt.Fprintf(out, "%-*s %-22s %-14s %-10s %s\n", w, n, "-", "-", "-", "-")
			continue
		}
		age := feeds.HumanAge(rec.Age(now))
		if rec.Stale(now, limit.maxAge) {
			stale = append(stale, n)
			age += " (stale)"
		}
		_, _ = fmt.Fprintf(out, "%-*s %-22s %-14s %-10s %s\n",
			w, n, rec.FetchedAt.Format("2006-01-02 15:04Z"), age, feeds.HumanBytes(rec.Bytes), short(rec.SHA256))
	}

	// Named like every other block, with the path beside the title rather than as it. The first
	// block here is headed in the product's own shape and this one was a lowercase label, so one
	// screen carried both.
	col := tui.For(out)
	_, _ = fmt.Fprintf(out, "\n%s  %s\n", col.Paint(tui.StyleMuted, "SOURCES"),
		col.Paint(tui.StyleMuted, "(cached in "+dir+")"))
	for _, n := range listed {
		_, _ = fmt.Fprintf(out, "  %-*s %s · %s\n", w, n, feeds.Describe(n), feeds.URL(n))
	}

	switch {
	case len(missing) == len(listed):
		_, _ = fmt.Fprintf(out, "\nNothing cached. Run `draugr feeds update` to fetch all of them.\n")
	case len(missing) > 0:
		_, _ = fmt.Fprintf(out, "\n%s %s not cached. Run `draugr feeds update %s`.\n",
			joinNames(missing), english.Choose(len(missing), "is", "are"), argNames(missing))
	}
	// A stale exploitability feed is still read; a stale Go vulnerability database is fetched again or
	// not read at all, so the
	// two get different consequences rather than one sentence that is wrong for one of them.
	var staleRanked []feeds.Name
	staleGo, staleDebian := false, false
	for _, n := range stale {
		switch n {
		case feeds.GoVulnDB:
			staleGo = true
			continue
		case feeds.DebianTracker:
			staleDebian = true
			continue
		}
		staleRanked = append(staleRanked, n)
	}
	if len(staleRanked) > 0 {
		_, _ = fmt.Fprintf(out, "\n%s older than %s. A scan uses it and marks the report stale. "+
			"Refresh with `draugr feeds update`.\n", joinNames(staleRanked), feeds.HumanAge(limit.maxAge))
	}
	if staleGo {
		_, _ = fmt.Fprintf(out, "\ngovulndb older than %s. A scan fetches it again before it runs, and govulncheck queries "+
			"vuln.go.dev if that fails; with --offline the control reports an error. Refresh with `draugr feeds update govulndb`.\n",
			feeds.HumanAge(limit.maxAge))
	}
	if staleDebian {
		_, _ = fmt.Fprintf(out, "\ndebian-tracker older than %s. A scan does not read it, and lowers no Debian finding on it, "+
			"until it is refreshed with `draugr feeds update debian-tracker`.\n", feeds.HumanAge(limit.maxAge))
	}
	_, _ = fmt.Fprintf(out, "\n%s\n", limit.line())
}

// statusFeeds are the feeds a status lists: every feed a scan can read without being asked, and each
// OSV.dev advisory feed, and the Debian tracker, that is cached or that the descriptor --saga names.
// A feed nothing asked for is left out, as nothing reads it.
func statusFeeds(cached map[feeds.Name]feeds.Record, limit feedLimit) []feeds.Name {
	out := feeds.Names()
	for _, n := range feeds.AdvisoryNames() {
		if _, ok := cached[n]; ok || slices.Contains(limit.advisories, n) {
			out = append(out, n)
		}
	}
	if _, ok := cached[feeds.DebianTracker]; ok || limit.debian {
		out = append(out, feeds.DebianTracker)
	}
	return out
}

// nameWidth is the width of the feed-name column: the longest name listed, and no less than the
// FEED heading's ten.
func nameWidth(names []feeds.Name) int {
	w := 10
	for _, n := range names {
		w = max(w, len(n))
	}
	return w
}

// short renders a digest at the length people actually compare, with the algorithm named so it
// is obvious what it is a digest of.
func short(sum string) string {
	if len(sum) <= 12 {
		return sum
	}
	return "sha256:" + sum[:12]
}

// argNames renders feed names as command arguments.
func argNames(names []feeds.Name) string {
	s := make([]string, len(names))
	for i, n := range names {
		s[i] = string(n)
	}
	return strings.Join(s, " ")
}

// joinNames renders feed names for a sentence.
func joinNames(names []feeds.Name) string {
	s := make([]string, len(names))
	for i, n := range names {
		s[i] = string(n)
	}
	return strings.Join(s, " and ")
}

// feedNames resolves command arguments to feeds, defaulting to all of them.
func feedNames(args []string) ([]feeds.Name, error) {
	if len(args) == 0 {
		return feeds.Names(), nil
	}
	var out []feeds.Name
	for _, a := range args {
		n := feeds.Name(strings.ToLower(a))
		if feeds.URL(n) == "" {
			known := append(append(feeds.Names(), feeds.AdvisoryNames()...), feeds.DebianTracker)
			return nil, fmt.Errorf("unknown feed %q; known feeds are %s", a, argNames(known))
		}
		out = append(out, n)
	}
	return out, nil
}
