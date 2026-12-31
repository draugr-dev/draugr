// Package toolconfig decides what a scanned repository's own configuration files may tell a scanner.
//
// Trivy, Grype and Syft each load a configuration file from the directory they run in, which is the
// checkout. A repository may set its findings aside there, and Draugr reads and reports that. The same
// files also take where to write, which server to send packages to, where to download a database from
// and policies that run as programs. Whoever wrote the repository chose those, and the scan runs with
// the files and credentials of whoever started it. So a tool is given a copy that holds only the
// settings about findings.
package toolconfig

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/draugr-dev/draugr/internal/english"
)

// maxFile is the most read of a configuration file, which is far above any real one.
const maxFile = 1 << 20

// tool is one program that loads configuration from the directory it runs in.
type tool struct {
	// env names the variable by which the operator picks a file. One that is set decides, and the
	// tool then reads nothing from its directory.
	env string
	// files are the names the tool looks for, in the order it tries them.
	files []string
	// allowed are the keys passed on, by their path. One ending in ".*" allows everything under it.
	allowed []string
	// paths are allowed keys whose values are files, which have to be inside the checkout.
	paths []string
	// ignores are the files of rules the tool reads from the directory whatever its configuration says.
	ignores []string
	// recorded are allowed keys that keep no finding from the report without a record of it: the tool
	// reports what they set aside, or they set nothing aside. One ending in ".*" covers what is under it.
	// Every other key is taken to hide some, so a key allowed later is until somebody settles it.
	recorded []string
}

var tools = map[string]tool{
	"trivy": {
		env:   "TRIVY_CONFIG",
		files: []string{"trivy.yaml"},
		allowed: []string{
			"severity", "timeout", "exit-on-eol",
			"scan.detection-priority", "scan.distro", "scan.file-patterns", "scan.parallel",
			"scan.skip-dirs", "scan.skip-files",
			"pkg.types", "pkg.relationships", "pkg.include-dev-deps",
			"vulnerability.ignore-status", "vulnerability.ignore-unfixed", "vulnerability.severity-source",
			"vulnerability.type",
			"license.*", "image.platform", "image.removed-pkgs", "kubernetes.k8s-version",
			"misconfiguration.scanners", "misconfiguration.include-non-failures",
			"misconfiguration.cloudformation.params",
			"misconfiguration.helm.api-versions", "misconfiguration.helm.kube-version",
			"misconfiguration.helm.set", "misconfiguration.helm.set-string",
			"misconfiguration.terraform.exclude-downloaded-modules",
		},
		// Not ignore-policy or rego: a Rego policy can read the environment and make requests.
		paths:   []string{"ignorefile", "vulnerability.vex", "misconfiguration.helm.values", "misconfiguration.terraform.vars"},
		ignores: []string{".trivyignore", ".trivyignore.yaml"},
		recorded: []string{
			"ignorefile", "timeout", "exit-on-eol", "scan.parallel", "scan.file-patterns",
			"scan.detection-priority", "vulnerability.severity-source",
			"pkg.include-dev-deps", "misconfiguration.include-non-failures",
		},
	},
	"grype": {
		env:   "GRYPE_CONFIG",
		files: anchoreFiles("grype"),
		allowed: []string{
			"ignore", "exclude", "only-fixed", "only-notfixed", "ignore-wontfix", "add-cpes-if-none",
			"distro", "platform", "name", "by-cve", "show-suppressed", "match-upstream-kernel-headers",
			"search.scope", "search.unindexed-archives", "search.indexed-archives",
			"match.*", "fix-channel.*",
			// The VEX statuses that bring back a match an ignore rule set aside, not a file.
			"vex-add",
		},
		paths: []string{"vex-documents"},
		// Grype lists each match a rule, a fix state or a VEX statement ignored.
		recorded: []string{
			"ignore", "only-fixed", "only-notfixed", "ignore-wontfix", "vex-documents", "vex-add",
			"by-cve", "show-suppressed", "name", "add-cpes-if-none", "match-upstream-kernel-headers", "fix-channel.*",
		},
	},
	"syft": {
		env:     "SYFT_CONFIG",
		files:   anchoreFiles("syft"),
		allowed: []string{"exclude", "scope", "default-catalogers", "select-catalogers", "platform"},
	},
}

// anchoreFiles are the names Grype and Syft look for in the directory they run in.
func anchoreFiles(name string) []string {
	var out []string
	for _, ext := range []string{"yaml", "yml", "json", "toml"} {
		out = append(out, "."+name+"."+ext)
	}
	for _, ext := range []string{"yaml", "yml", "json", "toml"} {
		out = append(out, "."+name+"/config."+ext)
	}
	return out
}

// warned holds what a warning has named, since one scan starts a tool many times.
var warned sync.Map

// Hold returns argv as it may run in dir, or in the current directory where dir is empty. Where the
// tool would load a configuration file from there, the command names a copy that holds the settings
// about findings. done removes the copy, and is never nil.
//
// A directory with no such file leaves argv as it is, and the tool goes on to the operator's own
// configuration, as it would have.
func Hold(dir string, argv []string) (held []string, done func(), err error) {
	done = func() {}
	if len(argv) == 0 {
		return argv, done, nil
	}
	t, ok := tools[strings.TrimSuffix(filepath.Base(argv[0]), ".exe")]
	if !ok || os.Getenv(t.env) != "" || slices.ContainsFunc(argv, func(a string) bool {
		return a == "--config" || strings.HasPrefix(a, "--config=")
	}) {
		return argv, done, nil
	}
	if dir == "" {
		dir = "."
	}
	name := t.file(dir)
	if name == "" {
		return argv, done, nil
	}
	kept, dropped, err := t.read(dir, name)
	if err != nil {
		return nil, done, fmt.Errorf("read the repository's %s: %w", name, err)
	}
	if len(dropped) > 0 {
		ignored := english.And(dropped)
		if _, said := warned.LoadOrStore(name+"\x00"+ignored, true); !said {
			slog.Warn("ignored settings in the scanned repository's "+name+
				": it may set findings aside, but not choose where a scanner writes, what it connects to or what it runs",
				"settings", ignored, "instead", instead(dropped))
		}
	}
	file, err := os.CreateTemp("", "draugr-config-*.yaml")
	if err != nil {
		return nil, done, err
	}
	done = func() { _ = os.Remove(file.Name()) }
	_, err = file.Write(kept)
	if err = errors.Join(err, file.Close()); err != nil {
		done()
		return nil, func() {}, err
	}
	return slices.Concat(argv[:1], []string{"--config", file.Name()}, argv[1:]), done, nil
}

// instead says where somebody who meant the ignored settings puts them.
func instead(dropped []string) string {
	var out []string
	for _, key := range dropped {
		switch key {
		case "ignore-policy", unread:
			out = append(out, "set findings aside with config.exclude in the descriptor")
		case "rego":
			out = append(out, "name custom checks with config.controls.iac.trivyConfig.checks in the descriptor")
		}
	}
	if len(out) < len(dropped) {
		out = append(out, "set what the scanning machine needs in the tool's own environment variables")
	}
	return strings.Join(out, "; ")
}

// unread stands for the settings of a file in a format that is not read.
const unread = "every setting, because it is not YAML or JSON"

// read returns the settings of the file that are passed on, as YAML, and the keys of the others.
func (t tool) read(dir, name string) (kept []byte, dropped []string, err error) {
	settings, dropped, err := t.settings(dir, name)
	if err != nil || settings == nil {
		return nil, dropped, err
	}
	kept, err = yaml.Marshal(settings)
	return kept, dropped, err
}

// settings returns the settings of the file that are passed on, and the keys of the others. None are
// passed on, and nil returned, from a file in a format that is not read.
func (t tool) settings(dir, name string) (kept map[string]any, dropped []string, err error) {
	if path.Ext(name) != ".yaml" && path.Ext(name) != ".yml" && path.Ext(name) != ".json" {
		return nil, []string{unread}, nil
	}
	// Through a root, so a link that leads out of the checkout is refused and not followed.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = root.Close() }()
	info, err := root.Stat(filepath.FromSlash(name))
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, errors.New("it is not a regular file")
	}
	f, err := root.Open(filepath.FromSlash(name))
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, nil, err
	}
	if len(raw) > maxFile {
		return nil, nil, fmt.Errorf("it is over %d MB", maxFile>>20)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, nil, err
	}
	kept, dropped = t.filter(root.FS(), "", doc)
	slices.Sort(dropped)
	return kept, dropped, nil
}

// filter keeps what is allowed of a map, whose own path is prefix. The tools read keys without regard
// to case, so they are compared and passed on in lower case.
func (t tool) filter(tree fs.FS, prefix string, m map[string]any) (kept map[string]any, dropped []string) {
	kept = map[string]any{}
	for k, v := range m {
		name := strings.ToLower(k)
		key := prefix + name
		switch {
		case slices.Contains(t.allowed, key):
			kept[name] = v
		case slices.Contains(t.paths, key):
			if insideOnly(tree, v) {
				kept[name] = v
			} else {
				dropped = append(dropped, key)
			}
		case t.allowsUnder(key):
			kept[name] = v
			if sub, ok := v.(map[string]any); ok && !slices.Contains(t.allowed, key+".*") {
				inner, more := t.filter(tree, key+".", sub)
				kept[name] = inner
				dropped = append(dropped, more...)
			}
		default:
			dropped = append(dropped, key)
		}
	}
	return kept, dropped
}

// allowsUnder reports whether something under key is allowed.
func (t tool) allowsUnder(key string) bool {
	return slices.ContainsFunc(slices.Concat(t.allowed, t.paths), func(a string) bool { return strings.HasPrefix(a, key+".") })
}

// insideOnly reports whether v is one or more files inside the tree, links followed.
func insideOnly(tree fs.FS, v any) bool {
	switch v := v.(type) {
	case string:
		info, err := fs.Stat(tree, path.Clean(v))
		return err == nil && info.Mode().IsRegular()
	case []any:
		return !slices.ContainsFunc(v, func(e any) bool { return !insideOnly(tree, e) })
	}
	return v == nil
}
