package scanners

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"sync"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// gitleaksConfigSchema is the JSON Schema for Gitleaks' Saga config
// (controllers.secrets.gitleaks). additionalProperties:false rejects mistyped keys.
//
// `config` is the case the repository cannot cover on its own. A `.gitleaks.toml` at the root of
// the scanned tree is extended without it (see gitleaksRepoRuleset), so a rule or allowlist that
// belongs to one repository needs nothing here. A ruleset shared across an organization lives
// outside every repository that uses it, and that is what this points at. Naming one replaces the
// repository's file, as `--config` does for Gitleaks run by hand.
const gitleaksConfigSchema = `{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "config": {
      "type": "string",
      "description": "Path to a Gitleaks TOML rules file, relative to where Draugr runs, for a ruleset shared across repositories. It replaces each scanned repository's own .gitleaks.toml. Without it, that file applies, or Gitleaks' built-in rules where the repository has none."
    },
    "history": {
      "type": "boolean",
      "default": false,
      "description": "Also scan the repository's commit history, for credentials removed from the tree but still fetchable by anyone who can clone. Off by default: it needs a full clone with every branch and tag, and takes several times as long as a tree scan. On a repository that commits large data many times it can also need tens of GB of memory. paths and ignore lower neither cost."
    }
  }
}`

// NewGitleaks returns a Scanner that runs Gitleaks over a checked-out repository to detect
// leaked secrets (credentials, tokens, keys). It serves the "secrets" control.
func NewGitleaks() plugin.Scanner {
	s := newRepoScanner(
		plugin.ScannerInfo{
			Name:         "gitleaks",
			Origin:       "gitleaks",
			Binary:       "gitleaks",
			Controls:     []string{"secrets"},
			TargetKinds:  []plugin.TargetKind{plugin.TargetRepository},
			ConfigSchema: json.RawMessage(gitleaksConfigSchema),
		},
		gitleaksArgs,
	)
	s.cacheVersion = sharedGitleaksVersion.version
	s.wantsHistory = gitleaksWantsHistory
	s.historyArgs = gitleaksHistoryArgs
	s.secrets = gitleaksSecrets
	s.run = gitleaksRun(gitleaksCSVAsSARIF(s.run), sharedGitleaksVersion.version)
	s.runLogged = gitleaksTree(func(ctx context.Context, dir string, argv []string) ([]byte, []byte, error) {
		return gitleaksExec(ctx, dir, argv)
	}, sharedGitleaksVersion.version)
	s.parse = parseGitleaks
	s.parseFile = parseGitleaksFile
	s.secretsFile = gitleaksSecretsFile
	s.settingFiles = gitleaksSettingFiles
	s.unlisted = gitleaksUnlisted
	s.named = gitleaksExtended
	return s
}

// parseGitleaks reads Gitleaks' SARIF, keeping of each finding's partial fingerprints only the
// commit.
//
// A history finding's fingerprints carry the commit's author name, author email, date and message:
// who committed a credential, and in what words. That is personal data a finding does not need,
// and it would travel into results.sarif, every cache entry and whatever a publisher uploads. The
// commit identifies the finding, and the secret itself never leaves the region's snippet, which
// the report does not carry.
func parseGitleaks(out []byte, _ string, _ plugin.Config) (sarif.Report, error) {
	report, err := sarif.FromSARIF(out)
	if err != nil {
		return sarif.Report{}, err
	}
	return withCommitOnly(report), nil
}

// parseGitleaksFile is parseGitleaks for the report at path, read one result at a time. A history
// pass's report grows with the history and runs to gigabytes, and what the run keeps is the
// findings, not the document.
func parseGitleaksFile(path, _ string, _ plugin.Config) (sarif.Report, error) {
	report, err := sarif.FromSARIFFile(path)
	if err != nil {
		return sarif.Report{}, err
	}
	return withCommitOnly(report), nil
}

// withCommitOnly keeps of each finding's partial fingerprints only the commit.
func withCommitOnly(report sarif.Report) sarif.Report {
	for i := range report.Results {
		kept := map[string]string{}
		if sha := report.Results[i].PartialFingerprints["commitSha"]; sha != "" {
			kept["commitSha"] = sha
		}
		report.Results[i].PartialFingerprints = nil
		if len(kept) > 0 {
			report.Results[i].PartialFingerprints = kept
		}
	}
	return report
}

// gitleaksSecrets returns the secret each result in a Gitleaks SARIF report matched, in report
// order. Gitleaks writes it as the region's snippet; a result without one gives "" and is never
// treated as a duplicate. Output that does not decode gives nil, which matches no result count and
// so leaves every finding in place.
func gitleaksSecrets(out []byte) []string {
	var doc struct {
		Runs []struct {
			Results []struct {
				Locations []struct {
					PhysicalLocation struct {
						Region struct {
							Snippet struct {
								Text string `json:"text"`
							} `json:"snippet"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if json.Unmarshal(out, &doc) != nil {
		return nil
	}
	var secrets []string
	for _, run := range doc.Runs {
		for _, r := range run.Results {
			secret := ""
			if len(r.Locations) > 0 {
				secret = r.Locations[0].PhysicalLocation.Region.Snippet.Text
			}
			secrets = append(secrets, secret)
		}
	}
	return secrets
}

// gitleaksSecretsFile is gitleaksSecrets for the report at path, read one result at a time. A
// report that cannot be read gives nil, as output that does not decode does.
func gitleaksSecretsFile(path string) []string {
	f, err := os.Open(path) // #nosec G304 -- a report path a Gitleaks run of this scan wrote
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	var secrets []string
	err = walkGitleaksResults(bufio.NewReader(f), func(raw json.RawMessage) error {
		var r struct {
			Locations []struct {
				PhysicalLocation struct {
					Region struct {
						Snippet struct {
							Text string `json:"text"`
						} `json:"snippet"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		secret := ""
		if len(r.Locations) > 0 {
			secret = r.Locations[0].PhysicalLocation.Region.Snippet.Text
		}
		secrets = append(secrets, secret)
		return nil
	})
	if err != nil {
		return nil
	}
	return secrets
}

// gitleaksArgs scans the working tree, writing SARIF to stdout. --exit-code 0 keeps the
// process successful even when secrets are found (findings are in the report, not the exit
// code); the secrets controller decides severity.
// gitleaksWantsHistory reports whether this scan needs a full clone.
func gitleaksWantsHistory(cfg plugin.Config) bool {
	v, _ := cfg["history"].(bool)
	return v
}

// gitleaksArgs scans the working tree. Always, whatever `history` says.
//
// The tree pass is what reports a live secret at the path it actually lives at. History alone
// cannot: `gitleaks git` reports the path a secret had in the commit that introduced it, so a
// file since renamed is reported under a directory that no longer exists.
//
// At trace level, because that is the only level at which Gitleaks names a file it skipped as an
// archive (see gitleaksUnread). The history pass is left at its default: it reads a text file's
// commits whatever the file's name.
func gitleaksArgs(dir string, cfg plugin.Config) []string {
	return append(gitleaksCommand("dir", "sarif", dir, cfg), gitleaksTraceArgs...)
}

// gitleaksHistoryArgs walks the commit history, or returns nothing when history was not asked
// for. Its findings are marked Historical by the caller. It asks for CSV, which costs Gitleaks far
// less memory to write than SARIF on a long history, and gitleaksCSVAsSARIF turns the report into
// SARIF before anything reads it.
func gitleaksHistoryArgs(dir string, cfg plugin.Config) []string {
	if !gitleaksWantsHistory(cfg) {
		return nil
	}
	return gitleaksCommand("git", gitleaksHistoryFormat, dir, cfg)
}

// gitleaksRulesetWarned holds each checkout whose .gitleaks.toml was refused and said so. The tree
// and history passes each build an argv from the same checkout, and one warning covers both.
var gitleaksRulesetWarned sync.Map

// gitleaksCommand builds the argv for one mode, writing its report in format. `--exit-code 0` keeps
// the process successful when secrets are found: findings live in the report, not the exit code,
// and the controller decides severity.
//
// The source is ".", and the tool runs inside the checkout. Gitleaks builds a finding's fingerprint
// from the path as given, and a `.gitleaksignore` entry is matched against that fingerprint, so a
// checkout's own path, a temporary directory named afresh on every run, would put every fingerprint
// out of reach of the entries a developer recorded with `gitleaks dir .` or `gitleaks git .`.
func gitleaksCommand(mode, format, dir string, cfg plugin.Config) []string {
	argv := []string{
		"gitleaks", mode, ".",
		"--report-format", format,
		// Not /dev/stdout: gitleaks opens this path, and opening a process's own fd 1 is not the
		// same as writing to it. See ReportPathToken.
		"--report-path", ReportPathToken,
		"--exit-code", "0",
		"--no-banner",
	}
	// Always a configuration, and always ours: it extends whatever the scan would otherwise have
	// used, the one the descriptor named, the repository's own, or Gitleaks' built-in ruleset, and
	// adds Draugr's.
	//
	// Composing it can fail on a machine with no writable home, and that is not a reason to skip
	// the scan. Falling back to the ruleset it would have extended keeps the secrets control
	// working; what is lost is one rule, and the run says nothing false about what it looked for.
	base := configPath(cfg, "config")
	refused := false
	if base == "" {
		repo, err := gitleaksRepoRuleset(dir)
		if errors.Is(err, errNotTOML) {
			// Its own rules would not run, and a pass would not say so. Gitleaks is not given the file to
			// fail on, since what one TOML parser refuses another may read.
			return append(argv, "--config", gitleaksNoRuleset(".gitleaks.toml is not valid TOML"))
		}
		if err != nil {
			refused = true
			if _, warned := gitleaksRulesetWarned.LoadOrStore(dir, true); !warned {
				slog.Warn(".gitleaks.toml not read; scanning with Gitleaks' built-in rules. Commit it, and any "+
					"file it extends, as a regular file inside the repository, or name a ruleset with config",
					"repository", dir, "reason", err)
			}
		}
		base = repo
	}
	composed, err := gitleaksConfigFor(base)
	switch {
	case err == nil:
		argv = append(argv, "--config", composed)
	case base != "":
		argv = append(argv, "--config", base)
	case refused:
		argv = append(argv, "--config", gitleaksNoRuleset(".gitleaks.toml was refused, and the ruleset to use instead could not be written"))
	}
	return argv
}
