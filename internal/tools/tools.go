// Package tools describes the external command-line scanners Draugr orchestrates and
// detects whether they are installed. It backs `draugr doctor`, an explicit preflight so a
// missing tool is reported up front with an install hint, instead of surfacing as a buried
// "executable file not found" error mid-scan.
//
// Detection only ever reads the environment (looks on PATH, runs a version probe). It never
// downloads or installs anything. Provisioning is a separate, opt-in step.
package tools

import (
	"context"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/draugr-dev/draugr/internal/netpolicy"
	"github.com/draugr-dev/draugr/internal/toolconfig"
)

// Tool describes an external executable a scanner shells out to.
type Tool struct {
	// Binary is the executable name looked up on PATH, e.g. "trivy".
	Binary string
	// VersionArgs prints the tool's version, e.g. ["--version"]. Empty skips the probe.
	VersionArgs []string
	// InstallHint tells the user how or where to install the tool when it's missing.
	InstallHint string
	// Category groups the tool: "scanner" (backs a control) or "utility" (supporting tool
	// like git or cosign). Shown in `tools list`.
	Category string
	// Optional marks a tool whose absence should not fail `doctor`. A nice-to-have that enhances
	// behavior (e.g. cosign for signature verification) rather than a requirement.
	Optional bool
	// VersionFrom reads the version out of the probe's output, for a tool that names more than
	// one. Nil takes the first semver-looking token, which is right for almost everything.
	VersionFrom func([]byte) string
	// ProbeEnv is layered over the environment for the probes below, each "K=V".
	//
	// For a tool that treats "what version are you" as an opportunity to call home. Semgrep does:
	// `semgrep --version` contacts semgrep.dev to see whether a newer release exists, and Draugr
	// asks on every scan, so the question would reach the network on a machine that has said it
	// has none. Disabling that returns the same answer.
	ProbeEnv []string
	// VersionReachesNetwork says the version probe contacts a host and no setting stops it.
	// govulncheck's does: `-version` prints the vulnerability database's date, which it reads from
	// vuln.go.dev unless -db names a local copy. Offline, the version is read from the binary's Go
	// build information instead, and the probe does not run.
	VersionReachesNetwork bool
	// DataArgs probes for data the tool needs beyond its own binary, Nuclei's template set, for
	// instance. Empty means the binary is all there is.
	//
	// Being on PATH is not the same as being able to run. A tool whose data is missing fails at
	// scan time with a message about a symptom, and `doctor` exists to answer "is this going to
	// fail" before the scan rather than after it.
	DataArgs []string
	// DataFiles are paths that must exist for the tool to work, tried in order. Used where the
	// tool cannot be asked cheaply: kube-bench only reveals a missing `cfg/` by attempting a
	// benchmark, and doctor must not run a scan to find out whether a scan would work.
	DataFiles []string
	// DataOK reads DataArgs' output and reports whether the data is there, plus a short
	// description for the report. Required when DataArgs is set.
	DataOK func(out []byte) (ok bool, detail string)
	// DataHint tells the user how to obtain the data when it is missing.
	DataHint string
	// Runtime is the program the tool runs on, which has to be on PATH beside it. The zero value
	// is a tool that needs nothing else to run.
	//
	// Not the same as how the tool is installed. gosec arrives as a release binary and still loads
	// a module's packages with `go`, so a host with gosec and no Go has a gosec that cannot run.
	Runtime Runtime
	// Image is the container image the tool runs from, pinned by digest, for a tool Draugr runs with
	// `docker run` rather than from PATH. Binary is then the name Draugr knows the tool by, and the
	// tool is present when the local Docker daemon holds this image. Empty for every other tool.
	//
	// Pinned by digest because a tag can be pushed again: a scan that ran one build of the tool's
	// rules yesterday would run another today under the same name, and the report could not say which.
	Image string
	// ImageVersion is the tool's release that Image holds, reported as its version when the image is
	// present. A digest names exactly one build, so the release is known without running it.
	ImageVersion string
}

// RuntimeDocker is Docker, which runs a tool from its container image.
var RuntimeDocker = Runtime{Binary: "docker", Name: "Docker"}

// KICSVersion is the KICS release the kics scanner runs, and KICSImage the image it runs it from,
// pinned by the digest of the multi-platform index Checkmarx published for that release, so one
// pin serves amd64 and arm64.
//
// Quoted literals on lines of their own, so a bump is a two-line change a reviewer can check against
// `docker buildx imagetools inspect checkmarx/kics:<version>`.
const (
	KICSVersion = "2.2.3"
	KICSImage   = "checkmarx/kics:v2.2.3@sha256:3a4b37f6dc3e76b0169130e670f439f6d58e3a297734ff9ce1ceac5430634120"
)

// PullCommand is the command that puts an image tool's image on this machine.
func PullCommand(t Tool) string { return "docker pull " + t.Image }

// Runtime is a program a tool runs on.
type Runtime struct {
	// Binary is the executable looked up on PATH, e.g. "go".
	Binary string
	// Name is what a reader calls it, e.g. "Go".
	Name string
}

// The runtimes a tool in the catalog runs on.
var (
	// RuntimeGo is the Go toolchain, which a tool analyzing Go source runs to load a module's
	// packages.
	RuntimeGo = Runtime{Binary: "go", Name: "Go"}
	// RuntimeNode is Node, which runs a tool installed as an npm package.
	RuntimeNode = Runtime{Binary: "node", Name: "Node"}
)

// Tool categories.
const (
	CategoryScanner = "scanner"
	CategoryUtility = "utility"
)

// Status is the outcome of detecting a Tool.
type Status struct {
	Tool    Tool
	Found   bool
	Path    string
	Version string
	// Err is set when the tool was found but the version probe failed (non-fatal).
	Err error
	// DataFound reports whether the tool's supporting data is present. Meaningless unless the
	// tool declares DataArgs; DataChecked says whether it was asked.
	DataChecked bool
	DataFound   bool
	// DataDetail describes what was found, e.g. a template-set version.
	DataDetail string
	// BuildGo is the Go release the binary was built with, read for a tool Draugr builds with Go
	// (GoToolchain). Empty for any other tool, and where the file carries no build information.
	BuildGo string
	// Unwritable lists the places the tool writes as it runs that cannot be written, each of which
	// fails a scan as surely as the tool being absent. Empty where every such place can be, or
	// nobody asked.
	Unwritable []Unwritable
}

// LookPathFunc resolves a binary name to a path (defaults to exec.LookPath).
type LookPathFunc func(string) (string, error)

// RunFunc executes argv and returns its output (defaults to running the command).
type RunFunc func(ctx context.Context, argv []string, env ...string) ([]byte, error)

// semverRE extracts the first dotted version number from tool output, e.g. "0.58.1" from
// Trivy's "Version: 0.58.1" or "2.43.0" from "git version 2.43.0".
var semverRE = regexp.MustCompile(`\d+\.\d+(?:\.\d+)?`)

// Catalog returns the external tools Draugr's built-in scanners use, keyed by binary name.
// Several scanners share one binary (trivy backs images, sca, and iac), so the catalog is
// keyed by the binary rather than the scanner.
func Catalog() map[string]Tool {
	return map[string]Tool{
		"trivy": {
			Binary:      "trivy",
			VersionArgs: []string{"--version"},
			InstallHint: "https://trivy.dev/latest/getting-started/installation/",
			Category:    CategoryScanner,
		},
		"grype": {
			Binary:      "grype",
			VersionArgs: []string{"version"},
			InstallHint: "https://github.com/anchore/grype#installation",
			Category:    CategoryScanner,
			// Grype is a matcher with no vulnerability data of its own, and it refuses to scan against a
			// database more than five days old, so a binary on PATH is not yet a scanner that can run.
			// Grype is asked rather than the disk inspected, because it is the only thing that knows
			// whether what is on disk is current enough to be used.
			DataArgs: []string{"db", "status", "-o", "json"},
			DataOK:   GrypeDBOK,
			DataHint: "run `grype db update`",
		},
		"osv-scanner": {
			Binary:      "osv-scanner",
			VersionArgs: []string{"--version"},
			InstallHint: "https://google.github.io/osv-scanner/installation/",
			Category:    CategoryScanner,
		},
		"retire": {
			Binary:      "retire",
			VersionArgs: []string{"--version"},
			InstallHint: "npm install -g retire, retire.js publishes to npm only, so it needs a Node runtime",
			Category:    CategoryScanner,
			Runtime:     RuntimeNode,
		},
		"gitleaks": {
			Binary:      "gitleaks",
			VersionArgs: []string{"version"},
			InstallHint: "https://github.com/gitleaks/gitleaks#installing",
			Category:    CategoryScanner,
		},
		"semgrep": {
			Binary:      "semgrep",
			VersionArgs: []string{"--version"},
			InstallHint: "https://semgrep.dev/docs/getting-started/",
			Category:    CategoryScanner,
			ProbeEnv:    []string{"SEMGREP_ENABLE_VERSION_CHECK=0"},
		},
		"govulncheck": {
			Binary:      "govulncheck",
			VersionArgs: []string{"-version"},
			VersionFrom: GovulncheckVersion,
			// Without -db, -version asks vuln.go.dev for the database's date.
			VersionReachesNetwork: true,
			InstallHint: "draugr tools install govulncheck, it is distributed as a Go package " +
				"and needs a Go toolchain to build",
			Category: CategoryScanner,
			Runtime:  RuntimeGo,
		},
		"gosec": {
			Binary:      "gosec",
			VersionArgs: []string{"-version"},
			InstallHint: "https://github.com/securego/gosec#installation",
			Category:    CategoryScanner,
			Runtime:     RuntimeGo,
		},
		"nuclei": {
			Binary:      "nuclei",
			VersionArgs: []string{"-version"},
			InstallHint: "https://docs.projectdiscovery.io/tools/nuclei/install",
			Category:    CategoryScanner,
			// Nuclei is a template engine with no templates of its own. Installed but empty, it
			// exits non-zero with "no templates provided for scan", which reads like a mistake in
			// the descriptor rather than a missing download.
			DataArgs: []string{"-templates-version"},
			DataOK:   NucleiTemplatesOK,
			DataHint: "run `nuclei -update-templates`",
		},
		"syft": {
			Binary:      "syft",
			VersionArgs: []string{"version"},
			InstallHint: "https://github.com/anchore/syft#installation",
			// Not a scanner: syft backs no control. It generates the SBOM evidence a Saga asks
			// for with config.sbom, so it is only required when that is switched on.
			Category: CategoryUtility,
		},
		"cosign": {
			Binary:      "cosign",
			VersionArgs: []string{"version"},
			InstallHint: "https://docs.sigstore.dev/cosign/system_config/installation/",
			Category:    CategoryUtility,
			Optional:    true, // enhances provenance verification; not required
		},
		"notation": {
			Binary:      "notation",
			VersionArgs: []string{"version"},
			InstallHint: "https://notaryproject.dev/docs/user-guides/installation/cli/",
			Category:    CategoryScanner,
		},
		"git": {
			Binary:      "git",
			VersionArgs: []string{"--version"},
			InstallHint: "https://git-scm.com/downloads",
			Category:    CategoryUtility,
		},
		"kube-bench": {
			Binary:      "kube-bench",
			VersionArgs: []string{"version"},
			InstallHint: "https://github.com/aquasecurity/kube-bench/releases, extract both the binary and its cfg/ directory",
			Category:    CategoryScanner,
			// kube-bench ships its benchmarks as a cfg/ tree beside the binary, and people
			// install the binary alone. Without it every run dies with "config file is missing
			// 'target_mapping' section", which names an internal structure rather than the
			// directory nobody copied.
			//
			// Checked on disk rather than by asking: the only way to make kube-bench admit the
			// configuration is missing is to start a benchmark, and doctor must not run a scan
			// to find out whether a scan would work. These are its own default search paths.
			DataFiles: []string{
				"{dataroot}/kube-bench/config.yaml", // what `draugr tools install` writes
				"{bindir}/cfg/config.yaml",          // a tarball extract, the commonest by hand
				"/etc/kube-bench/cfg/config.yaml",
				"/usr/local/share/kube-bench/cfg/config.yaml",
				"/opt/kube-bench/cfg/config.yaml",
				"./cfg/config.yaml",
			},
			DataHint: "run `draugr tools install kube-bench`, which fetches the binary and its cfg/ tree together",
		},
		// Not one `draugr tools install` fetches: Draugr runs the prowler on PATH. Its tables of what
		// each check reads come from one release, ProwlerTablesVersion.
		"prowler": {
			Binary:      "prowler",
			VersionArgs: []string{"--version"},
			InstallHint: "Apache-2.0; install with `pip install prowler` (Python 3.10 to 3.13) or run the " +
				"prowlercloud/prowler container image, which `draugr tools install` does not fetch. See " +
				"internal/scanners/prowler.md",
			Category: CategoryScanner,
			// `prowler --version` asks api.github.com for the newest release and has no flag to stop
			// it. Pointed at a proxy that refuses at once, the request fails and Prowler prints its
			// version alone.
			ProbeEnv: []string{
				"HTTPS_PROXY=http://127.0.0.1:1", "https_proxy=http://127.0.0.1:1", "NO_PROXY=", "no_proxy=",
			},
		},
		"kubectl": {
			Binary:      "kubectl",
			VersionArgs: []string{"version", "--client"},
			InstallHint: "https://kubernetes.io/docs/tasks/tools/",
			Category:    CategoryUtility,
		},
		// Runs KICS for the iac control, which a descriptor turns on; nothing else needs it, so it is
		// optional until a descriptor selects a scanner that does.
		"docker": {
			Binary:      "docker",
			VersionArgs: []string{"--version"},
			InstallHint: "https://docs.docker.com/get-started/get-docker/",
			Category:    CategoryUtility,
			Optional:    true,
		},
		// Not a binary on PATH: Draugr runs KICS from its image, with no network and the checkout
		// mounted read-only, and `draugr tools install` does not pull it. Optional for the reason
		// docker is.
		"kics": {
			Binary:       "kics",
			Image:        KICSImage,
			ImageVersion: KICSVersion,
			InstallHint:  "needs Docker, then `docker pull " + KICSImage + "`",
			Category:     CategoryScanner,
			Optional:     true,
			Runtime:      RuntimeDocker,
		},
	}
}

// ProwlerTablesVersion is the Prowler release whose source the scanner's tables of what each check
// reads were taken from, for AWS by scripts/prowler-check-reads.py and for Google Cloud from
// each check's clients. Prowler is the one on PATH, of whatever release, so `draugr doctor` says when
// it is another one, and tool-bump's scheduled run raises an issue when Prowler publishes a newer one,
// which is the cue to regenerate the tables and move this.
//
// A quoted literal on a line of its own: tool-bump reads it with grep.
const ProwlerTablesVersion = "5.55.0"

// All returns the catalog's tools sorted by binary name, for a full environment check when
// no Saga narrows the set.
func All() []Tool {
	cat := Catalog()
	out := make([]Tool, 0, len(cat))
	for _, t := range cat {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Binary < out[j].Binary })
	return out
}

// readBuildGo reads the Go a binary was built with. A variable so a test can name one for a path
// that is not a Go binary.
var readBuildGo = ReadBuildGo

// readModuleVersion reads the version of the module a Go binary was built from, without running
// it: "1.9.0" for one built by `go install golang.org/x/vuln/cmd/govulncheck@v1.9.0`. Empty for a
// binary that is not Go, or one built from a checkout, which records "(devel)". A variable so a test
// can name one for a path.
var readModuleVersion = func(path string) string {
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return ""
	}
	return semverRE.FindString(info.Main.Version)
}

// Detect reports whether a tool is on PATH and, if so, its version. lookPath and run are
// injectable for testing; nil uses the real environment.
func Detect(ctx context.Context, t Tool, lookPath LookPathFunc, run RunFunc) Status {
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if run == nil {
		run = defaultRun
	}

	st := Status{Tool: t}
	if t.Image != "" {
		return detectImage(ctx, st, lookPath, run)
	}
	path, err := lookPath(t.Binary)
	if err != nil {
		return st // not found on PATH
	}
	st.Found = true
	st.Path = path
	if GoToolchain(t.Binary) != "" {
		st.BuildGo = readBuildGo(path)
	}

	if len(t.VersionArgs) == 0 {
		return st
	}
	if t.VersionReachesNetwork && netpolicy.Offline() {
		st.Version = readModuleVersion(path)
		return st
	}
	out, err := run(ctx, append([]string{t.Binary}, t.VersionArgs...), t.ProbeEnv...)
	if err != nil {
		st.Err = err // found, but couldn't read version; report it rather than failing detection
		return st
	}
	if t.VersionFrom != nil {
		st.Version = t.VersionFrom(out)
	} else {
		st.Version = semverRE.FindString(string(out))
	}

	switch {
	case len(t.DataArgs) > 0 && t.DataOK != nil:
		st.DataChecked = true
		dataOut, dataErr := run(ctx, append([]string{t.Binary}, t.DataArgs...), t.ProbeEnv...)
		if dataErr == nil {
			st.DataFound, st.DataDetail = t.DataOK(dataOut)
		}
	case len(t.DataFiles) > 0:
		st.DataChecked = true
		for _, p := range t.DataFiles {
			// {bindir} is where a tarball extract leaves the data, beside the binary. Which is the
			// commonest install and the one a fixed list of system paths would miss. {dataroot} is
			// where `draugr tools install` puts it, which DRAUGR_HOME moves.
			expanded := expandDataPath(strings.ReplaceAll(p, "{bindir}", filepath.Dir(st.Path)))
			if fileExists(expanded) {
				st.DataFound, st.DataDetail = true, expanded
				break
			}
		}
	}
	return st
}

// detectImage reports a tool that runs from its image as found when the local Docker daemon holds
// that image, at the digest the catalog pins, and names the image as its path.
//
// Asked of the daemon rather than of a registry: a scan runs the image with pulling turned off, so
// an image the daemon does not hold is one the scan cannot run, whatever a registry has. No docker on
// PATH, or a daemon that does not answer, is not found too, and Err says which, since the image may
// well be there.
func detectImage(ctx context.Context, st Status, lookPath LookPathFunc, run RunFunc) Status {
	engine := st.Tool.Runtime.Binary
	if engine == "" {
		engine = RuntimeDocker.Binary
	}
	if _, err := lookPath(engine); err != nil {
		st.Err = err
		return st
	}
	if _, err := run(ctx, []string{engine, "image", "inspect", "--format", "{{.Id}}", st.Tool.Image}); err != nil {
		st.Err = err
		return st
	}
	st.Found, st.Path, st.Version = true, st.Tool.Image, st.Tool.ImageVersion
	return st
}

// ErrRuntimeMissing marks an install that failed because this host lacks the runtime a tool is
// built with, rather than because of the tool, the network or the pin.
//
// The distinction is what lets `draugr tools install` with no arguments mean "everything this host
// can have". Asking for a named tool and being told it worked has to stay a guarantee, so a named
// install still fails; asking for what is available should not refuse nine installs to report that
// a tenth needs a toolchain nobody asked for.
//
// Three runtimes reach this: the Go toolchain, npm and Python. Each is absent or too old in the
// same way and for the same kind of reason.
var ErrRuntimeMissing = errors.New("this host does not have the runtime the tool is built with")

// RuntimeMissing marks an error as one of those without changing what it says.
//
// Wrapping with %w would append the sentinel's own sentence to a message that has already said the
// same thing more precisely, and the reader gets the specific one. This keeps the text theirs and
// makes the classification something the caller can test for.
func RuntimeMissing(err error) error { return runtimeMissing{err} }

type runtimeMissing struct{ err error }

func (e runtimeMissing) Error() string      { return e.err.Error() }
func (e runtimeMissing) Unwrap() error      { return e.err }
func (runtimeMissing) Is(target error) bool { return target == ErrRuntimeMissing }

// GovulncheckVersion reads govulncheck's own version from its `-version` output.
//
// That output names two versions, the toolchain's first:
//
//	Go: go1.26.7
//	Scanner: govulncheck@v1.5.0
//
// Taking the first semver-looking token reports the Go toolchain as the scanner's version. A
// number that is real, plausible, and about something else, which then travels into every report
// the scanner produces. The Scanner line is read instead, and an output without one yields
// nothing rather than the wrong thing.
func GovulncheckVersion(out []byte) string {
	for _, line := range strings.Split(string(out), "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "Scanner:")
		if !ok {
			continue
		}
		return semverRE.FindString(rest)
	}
	return ""
}

// fileExists reports whether path is a readable file or directory.
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// expandDataPath resolves {dataroot} to DataRoot, so a catalog entry can name what the install
// writes wherever DRAUGR_HOME puts it, and a leading ~ to the user's home. A path under a
// {dataroot} that cannot be worked out is left as written, which exists nowhere and so reads as
// absent.
func expandDataPath(path string) string {
	if rest, ok := strings.CutPrefix(path, "{dataroot}"); ok {
		root, err := DataRoot()
		if err != nil {
			return path
		}
		return root + rest
	}
	return expandHome(path)
}

// expandHome resolves a leading ~ so a catalog entry can name a path under the user's home
// without the catalog knowing whose home it is.
func expandHome(path string) string {
	if !strings.HasPrefix(path, "~/") {
		return path
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}
	return filepath.Join(home, path[2:])
}

// defaultRun runs the version probe, capturing stdout and stderr (some tools print their
// version to stderr).
func defaultRun(ctx context.Context, argv []string, env ...string) ([]byte, error) {
	argv, done, err := toolconfig.Hold("", argv)
	if err != nil {
		return nil, err
	}
	defer done()
	// Running the configured tool is the point; no shell, and argv comes from the typed
	// catalog above, not user input.
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) // #nosec G204 -- version probe of a catalog-defined tool // nosem: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	return cmd.CombinedOutput()
}

// nucleiTemplatesVersionRE reads `nuclei -templates-version`, which prints
//
//	[INF] Public nuclei-templates version: v10.4.6 (/home/you/nuclei-templates)
//
// and exits 0 whatever it found, so the exit code says nothing.
//
// A blank version does not mean an empty directory. Nuclei reads the version from its own config
// under ~/.config/nuclei, so a template set restored without that config, which is what a CI cache
// of ~/nuclei-templates produces, prints a blank version over thirteen thousand usable templates.
// Nuclei loads and runs them in that state. The directory is the thing to ask.
var nucleiTemplatesVersionRE = regexp.MustCompile(`nuclei-templates version:\s*(\S+)?\s*\(([^)]*)\)`)

// GrypeDBOK reports whether Grype has a usable vulnerability database, and when it was built.
//
// `valid` is Grype's own verdict and the only one worth reporting: a database file can exist,
// be readable, and still be one Grype will refuse to scan with because it is too old or its
// schema belongs to a version of the tool that is no longer served.
func GrypeDBOK(out []byte) (bool, string) {
	var status struct {
		Built string `json:"built"`
		Valid bool   `json:"valid"`
	}
	if json.Unmarshal(out, &status) != nil || !status.Valid {
		return false, ""
	}
	return true, "built " + status.Built
}

// NucleiTemplateSet is what `nuclei -templates-version` says is installed, checked against the
// directory it names.
type NucleiTemplateSet struct {
	Present bool   // the directory holds templates Nuclei can load
	Version string // empty where Nuclei could not say, which happens with templates present
	Dir     string
}

// NucleiTemplates reads `nuclei -templates-version` and confirms against the directory.
func NucleiTemplates(out []byte) NucleiTemplateSet {
	m := nucleiTemplatesVersionRE.FindSubmatch(out)
	if m == nil {
		return NucleiTemplateSet{}
	}
	set := NucleiTemplateSet{Version: string(m[1]), Dir: string(m[2])}
	set.Present = set.Version != "" || hasTemplates(set.Dir)
	return set
}

// NucleiTemplatesOK reports whether Nuclei has a template set, and which. Exported because the
// scanner checks the same thing after asking Nuclei to download one, the tool exits 0 either
// way, so the answer has to come from the same place `doctor` gets it.
func NucleiTemplatesOK(out []byte) (bool, string) {
	set := NucleiTemplates(out)
	switch {
	case !set.Present:
		return false, set.Dir
	case set.Version == "":
		return true, "version unknown (" + set.Dir + ")"
	default:
		return true, set.Version + " (" + set.Dir + ")"
	}
}

// hasTemplates reports whether a directory holds at least one template. Stops at the first, so a
// full set of thirteen thousand costs one file rather than a walk.
func hasTemplates(dir string) bool {
	if dir == "" {
		return false
	}
	found := false
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // an unreadable entry is not a template; keep looking
		}
		if !d.IsDir() && (strings.HasSuffix(d.Name(), ".yaml") || strings.HasSuffix(d.Name(), ".yml")) {
			found = true
			return fs.SkipAll
		}
		return nil
	})
	return found
}
