package git

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// ContentDigest names content in sixteen hex characters: the first eight bytes of its SHA-256.
func ContentDigest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// digestOf is ContentDigest of what r holds, without holding it.
func digestOf(r io.Reader) string {
	sum := sha256.New()
	if _, err := io.Copy(sum, r); err != nil {
		return ContentDigest([]byte(unreadable))
	}
	return hex.EncodeToString(sum.Sum(nil)[:8])
}

// TreeDigest is PathDigest of a file inside the tree at dir. A link that leads out of the tree is
// named as unreadable: whoever wrote the tree chose the target, and the digest of a short secret is
// enough to test guesses against.
func TreeDigest(dir, name string) (string, bool) {
	path := filepath.Join(dir, filepath.FromSlash(name))
	if _, err := os.Lstat(path); err != nil {
		return "", false
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return ContentDigest([]byte(unreadable)), true
	}
	defer func() { _ = root.Close() }()
	if _, err := root.Stat(filepath.FromSlash(name)); err != nil {
		return ContentDigest([]byte(unreadable)), true
	}
	return PathDigest(path)
}

// unreadable stands in a directory's listing for a file under it that could not be read, so the
// listing still changes when the file does appear or disappear.
const unreadable = "unreadable"

// PathDigest names what is at path in sixteen hex characters, and false where nothing is there.
//
// A file is named by its content. A directory is named by its listing: every file under it, by its
// path from the directory with forward slashes, in sorted order, each with its own digest, so a
// file added, removed, renamed or edited anywhere under it changes the name. A link is followed, as
// the tool that reads the file follows it.
//
// Only digests are kept, never the content: what is named may be a ruleset or an ignore file in a
// repository whose report is uploaded where others read it.
func PathDigest(path string) (string, bool) {
	info, err := os.Stat(path)
	if err != nil {
		return "", false
	}
	if !info.IsDir() {
		if !info.Mode().IsRegular() {
			return ContentDigest([]byte(unreadable)), true // a device or a pipe can be read without end
		}
		f, err := os.Open(path) // #nosec G304 -- a path a descriptor or a checkout names, read to digest it
		if err != nil {
			return ContentDigest([]byte(unreadable)), true
		}
		defer func() { _ = f.Close() }()
		return digestOf(f), true
	}
	// Read through a root opened on the directory, so a link under it that leads out of it is read
	// as unreadable rather than followed to a file elsewhere on the machine.
	root, err := os.OpenRoot(path)
	if err != nil {
		return ContentDigest([]byte(unreadable)), true
	}
	defer func() { _ = root.Close() }()
	fsys := root.FS()
	var listing strings.Builder
	// WalkDir visits in lexical order, which is the sorted order the listing needs.
	_ = fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		digest := ContentDigest([]byte(unreadable))
		if info, err := fs.Stat(fsys, p); err == nil && info.Mode().IsRegular() {
			if f, err := fsys.Open(p); err == nil {
				digest = digestOf(f)
				_ = f.Close()
			}
		}
		listing.WriteString(p + "\x00" + digest + "\n")
		return nil
	})
	return ContentDigest([]byte(listing.String())), true
}
