package toolconfig

import (
	"cmp"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// Settings are what a tool takes from the configuration in the directory it runs in.
type Settings struct {
	// File is the configuration file, by its path from the directory with forward slashes.
	File string
	// Set are the settings passed on that hold a value, by their path, sorted: `scan.skip-dirs`.
	Set []string
	// Names are the files those settings name, by their path from the directory, sorted. Their content
	// decides what the tool reports as the settings do.
	Names []string
	// ignorefile is the file of rules the settings name, in place of the tool's own.
	ignorefile []string
}

// Loaded returns what the program binary takes from the configuration in dir, or in the current
// directory where dir is empty. It answers for the file Hold passes on, and false where Hold passes on
// none: the directory holds no such file, or the operator named another.
//
// A file that cannot be read has its name and no settings. Hold refuses to run the tool with it.
func Loaded(binary, dir string) (Settings, bool) {
	t, ok := tools[binary]
	if !ok || os.Getenv(t.env) != "" {
		return Settings{}, false
	}
	dir = cmp.Or(dir, ".")
	name := t.file(dir)
	if name == "" {
		return Settings{}, false
	}
	s := Settings{File: name}
	kept, _, err := t.settings(dir, name)
	if err != nil {
		return s, true
	}
	t.collect(&s, "", kept)
	slices.Sort(s.Set)
	slices.Sort(s.Names)
	s.Names = slices.Compact(s.Names)
	return s, true
}

// Files are the files in dir, or in the current directory where dir is empty, that decide what the
// program binary reports: its configuration file, the files that names, and its files of rules, by their
// path from the directory, sorted. One that is not there is not among them.
func Files(binary, dir string) []string {
	var out []string
	for _, name := range tools[binary].ignores {
		if info, err := os.Stat(filepath.Join(cmp.Or(dir, "."), name)); err == nil && !info.IsDir() {
			out = append(out, name)
		}
	}
	if s, ok := Loaded(binary, dir); ok {
		out = append(append(out, s.File), s.Names...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Rules are the files of rules the program binary sets findings aside by in dir, or in the current
// directory where dir is empty: the one its configuration names as ignorefile, or else its own.
func Rules(binary, dir string) []string {
	t := tools[binary]
	if s, ok := Loaded(binary, dir); ok && slices.Contains(s.Set, "ignorefile") {
		return s.ignorefile
	}
	return slices.DeleteFunc(Files(binary, dir), func(name string) bool { return !slices.Contains(t.ignores, name) })
}

// Hides are the settings binary's configuration in dir makes that can keep findings from the report
// with no record of them, and the file that makes them. Settings under a prefix in except are left out:
// the ones a scan of another kind reads.
func Hides(binary, dir string, except ...string) (file string, keys []string) {
	s, ok := Loaded(binary, dir)
	if !ok {
		return "", nil
	}
	for _, key := range s.Set {
		listed := slices.ContainsFunc(tools[binary].recorded, func(r string) bool {
			under, all := strings.CutSuffix(r, "*")
			return key == r || all && strings.HasPrefix(key, under)
		})
		if !listed && !slices.ContainsFunc(except, func(p string) bool { return strings.HasPrefix(key, p) }) {
			keys = append(keys, key)
		}
	}
	return s.File, keys
}

// file is the configuration file the tool loads from dir, the first of its names that is there, or "".
func (t tool) file(dir string) string {
	for _, f := range t.files {
		if _, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(f))); err == nil {
			return f
		}
	}
	return ""
}

// collect adds the settings of m that hold a value to s, and the files they name. prefix is m's own path.
func (t tool) collect(s *Settings, prefix string, m map[string]any) {
	for k, v := range m {
		key := prefix + k
		if sub, ok := v.(map[string]any); ok {
			t.collect(s, key+".", sub)
			continue
		}
		if empty(v) {
			continue
		}
		s.Set = append(s.Set, key)
		if slices.Contains(t.paths, key) {
			s.Names = append(s.Names, fileNames(v)...)
			if key == "ignorefile" {
				s.ignorefile = fileNames(v)
			}
		}
	}
}

// empty reports a value that sets nothing: no value, an empty text or list, or false.
func empty(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(v) == ""
	case []any:
		return len(v) == 0
	case bool:
		return !v
	}
	return false
}

// fileNames are the files a setting's value names. The filter kept only files inside the directory.
func fileNames(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{path.Clean(v)}
	case []any:
		var out []string
		for _, e := range v {
			out = append(out, fileNames(e)...)
		}
		return out
	}
	return nil
}
