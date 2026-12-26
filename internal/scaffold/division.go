package scaffold

import (
	"context"
	"io/fs"
	"maps"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/draugr-dev/draugr/internal/git"
	"github.com/draugr-dev/draugr/internal/inventory"
)

// division is how a per-deployable scaffold shares out the files no build context holds.
type division struct {
	// root are the entries the root component's paths name: what no deployable builds from.
	root []string
	// shared are, for each Go module a deployable builds, the entries of its code outside every
	// build context, which each deployable building the module names beside its own context.
	shared map[string][]string
}

// divide shares out the files of a tree among the components a per-deployable scaffold writes.
//
// A file a build context holds, or a deployable's paths name, is that deployable's. Go code of a
// module a deployable builds from is on every deployable building that module, since without an
// import graph any of them may build it, and a finding in it ranks by each one's answers rather
// than by an answer given for something else. Everything else is the root component's.
//
// Shared code has to be named on the deployables, not left to nobody. Go analysis already gives
// a finding in a file no component's paths hold to every component naming the module's go.mod,
// but every other scanner reads only the files a component's paths hold, and would read none of it.
//
// Directories are shared out whole where they can be, so the paths stay short: a directory holding
// Go code goes to the deployables with everything in it, such as a package's testdata, and one
// holding none goes to the root. A directory is opened only where it holds a build context, a file
// a deployable names, or a module or dependency file of its own. Directories of docs, examples and
// tests stay on the root, since nothing there is deployed. The scanners' configuration files are
// nobody's, since every component's checkout keeps them whatever its paths say, and nor are
// Draugr's own files.
func divide(files []string, t inventory.Tree, ds []Deployable) division {
	v := divider{
		t:        t,
		children: map[string]map[string]bool{},
		isDir:    map[string]bool{},
		goCode:   map[string]bool{},
		built:    map[string]bool{},
		out:      division{shared: map[string][]string{}},
	}
	for _, d := range ds {
		if d.Context == "" {
			continue
		}
		if m, ok := git.InnermostModule(d.Context, t.Go); ok {
			v.built[m] = true
		}
		if d.Context != "." {
			v.owned = append(v.owned, d.Context)
			v.owned = append(v.owned, d.Paths...)
		}
	}
	v.units = append(slices.Clone(t.Go), t.Parts...)
	config := git.RootConfig()
	seen := map[string]bool{}
	for _, f := range files {
		if seen[f] || slices.Contains(config, f) || describesTree(f) || v.ownedEntry(f) {
			continue
		}
		seen[f] = true
		if m, ok := git.InnermostModule(f, t.Go); ok && v.built[m] && strings.HasSuffix(f, ".go") {
			for dir := path.Dir(f); dir != "." && dir != m; dir = path.Dir(dir) {
				v.goCode[dir] = true
			}
		}
		for child, dir := f, path.Dir(f); ; child, dir = dir, path.Dir(dir) {
			if v.children[dir] == nil {
				v.children[dir] = map[string]bool{}
			}
			v.children[dir][child] = true
			if dir == "." || v.isDir[dir] {
				break
			}
			v.isDir[dir] = true
		}
	}
	v.visit(".")
	return v.out
}

// divider holds what divide works from while it walks the tree.
type divider struct {
	t inventory.Tree
	// owned are the build contexts and the entries deployables' paths name.
	owned []string
	// units are the directories holding a module or dependency file of their own.
	units []string
	// children are the entries of each directory that hold a file left to share out.
	children map[string]map[string]bool
	// isDir are the directories among the children.
	isDir map[string]bool
	// goCode are the directories holding Go code of a module a deployable builds.
	goCode map[string]bool
	// built are the Go modules a deployable builds from.
	built map[string]bool
	out   division
}

// ownedEntry reports whether rel is an entry a deployable's context or paths hold.
func (v *divider) ownedEntry(rel string) bool {
	return slices.ContainsFunc(v.owned, func(o string) bool { return holds(o, rel) })
}

// opened reports whether dir has to be shared out entry by entry rather than whole: it holds a
// build context or an entry a deployable names, or a module or dependency file of its own beneath
// it.
func (v *divider) opened(dir string) bool {
	beneath := func(e string) bool { return strings.HasPrefix(e, dir+"/") }
	return slices.ContainsFunc(v.owned, beneath) || slices.ContainsFunc(v.units, beneath)
}

// visit shares out the entries of dir, in order.
func (v *divider) visit(dir string) {
	for _, rel := range slices.Sorted(maps.Keys(v.children[dir])) {
		if v.isDir[rel] && v.opened(rel) {
			v.visit(rel)
			continue
		}
		m, ok := git.InnermostModule(rel, v.t.Go)
		code := strings.HasSuffix(rel, ".go")
		if v.isDir[rel] {
			code = v.goCode[rel]
		}
		if ok && v.built[m] && code && !heldBy(v.t.NonShipping, rel) {
			v.out.shared[m] = append(v.out.shared[m], rel)
			continue
		}
		v.out.root = append(v.out.root, rel)
	}
}

// describesTree reports whether rel is Draugr's own: a descriptor or fragment, or a file under a
// .draugr directory, where a scan keeps what it writes. They describe the tree rather than build
// it, and init writes the descriptor after reading the tree, so naming one would make a second run
// write something the first did not.
func describesTree(rel string) bool {
	for _, suffix := range []string{".saga.yaml", ".saga.yml", ".saga-fragment.yaml", ".saga-fragment.yml"} {
		if strings.HasSuffix(rel, suffix) {
			return true
		}
	}
	return slices.Contains(strings.Split(path.Dir(rel), "/"), ".draugr")
}

// holds reports whether the paths entry e holds rel: rel is e, or beneath it.
func holds(e, rel string) bool {
	return rel == e || strings.HasPrefix(rel, e+"/")
}

// heldBy reports whether one of the paths entries holds rel.
func heldBy(entries []string, rel string) bool {
	return slices.ContainsFunc(entries, func(e string) bool { return holds(e, rel) })
}

// treeFiles lists the files of the tree at root, relative to it with forward slashes. Where root is
// in a git work tree, git's own list: what a scan's checkout of it holds, without the build output
// and local files it ignores, which a paths entry naming would fail the scan. Otherwise every file
// a walk finds outside the directories inventory skips.
func treeFiles(root string) []string {
	if files, err := git.WorkingTreeFiles(context.Background(), root); err == nil {
		return files
	}
	var files []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil //nolint:nilerr // an unreadable subtree holds nothing to share out
		}
		if d.IsDir() {
			if p != root && inventory.Skips(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return nil //nolint:nilerr // outside the root cannot happen under WalkDir
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	return files
}
