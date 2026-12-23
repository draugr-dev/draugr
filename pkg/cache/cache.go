// Package cache stores scan results keyed by content hash so unchanged targets are not
// re-scanned. Keys come from plugin.ComputeCacheKey, a hex SHA, with the revision the engine
// resolved appended after an "@".
package cache

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

// Cache stores and retrieves scan reports by key.
type Cache interface {
	// Get returns the cached report for key, or ok=false on miss/expiry.
	Get(key string) (sarif.Report, bool)
	// Put stores report under key.
	Put(key string, report sarif.Report) error
}

// Description is what a cache can say about itself, for a report that has to explain a reused
// finding to somebody reading it later.
//
// The directory as it was given, not resolved and not probed. In CI it is usually an archive the
// platform restored under a key the pipeline chose, and whether that key still describes this tree
// is the pipeline's fact rather than the scan's. Naming the path is enough to tell a CI cache from
// a laptop's.
type Description struct {
	Dir      string
	TTL      time.Duration
	ReadOnly bool
}

// Describer is a cache that can say where it is and how long it keeps things.
//
// Optional, and asked for with a type assertion, so a cache that cannot answer stays a valid Cache
// and a caller that does not care is unaffected.
type Describer interface {
	Describe() Description
}

// StampedGetter is a cache that reports when an entry was written, as well as what it holds.
//
// Age is the difference between reusing an hour-old answer and a day-old one, and the entry knows
// it. Get throws it away, and widening Get would break every implementation for the one caller
// that wants it.
type StampedGetter interface {
	GetStamped(key string) (report sarif.Report, storedAt time.Time, ok bool)
}

// entry is a stored record with its creation time (for TTL).
type entry struct {
	Report   sarif.Report `json:"report"`
	StoredAt time.Time    `json:"storedAt"`
	// Scored lists the results that carry a score, by index. A result's HasScore is not part of
	// its JSON, so without this a cached finding read back with no score at all: its severity fell
	// back to its SARIF level, and a critical scored 9.5 ranked as a high one. Kept here rather than
	// on Result, whose JSON other outputs print.
	Scored []int `json:"scored,omitempty"`
	// Uses is each result's Result.Uses, by index, for the results that carry one. Kept here for the
	// reason Scored is: it is not part of a result's JSON, and a cached run would otherwise lose the
	// reference a folded row is chosen by.
	Uses map[int]string `json:"uses,omitempty"`
	// ImportedRepositories is each result's Result.ImportedRepository, by index, for the results that
	// carry one, kept for the reason Uses is: a cached import would otherwise lose the repository it
	// is correlated in, and count a flaw twice that the same run uncached counts once.
	ImportedRepositories map[int]string `json:"importedRepositories,omitempty"`
	// ImportFormats is each result's Result.ImportFormat, by index, for the results that carry one,
	// kept for the reason Uses is: a cached import of a tool's JSON would otherwise name its copy of
	// a flaw as though it came from the tool's SARIF.
	ImportFormats map[int]string `json:"importFormats,omitempty"`
	// Resources is each result's Result.Resource, by index, for the results that name one, kept for
	// the reason Uses is: a cached report would otherwise lose the names that keep two tools' copies
	// of a check on two resources apart, and count a finding under another resource's copy where
	// the same run uncached does not.
	Resources map[int]sarif.Resource `json:"resources,omitempty"`
}

// newEntry records which of a report's results carry a score, each `uses:` reference, and the
// other fields a result's JSON leaves out.
func newEntry(report sarif.Report, at time.Time) entry {
	e := entry{Report: report, StoredAt: at}
	for i, r := range report.Results {
		if r.HasScore {
			e.Scored = append(e.Scored, i)
		}
		if r.Uses != "" {
			if e.Uses == nil {
				e.Uses = map[int]string{}
			}
			e.Uses[i] = r.Uses
		}
		if r.ImportedRepository != "" {
			if e.ImportedRepositories == nil {
				e.ImportedRepositories = map[int]string{}
			}
			e.ImportedRepositories[i] = r.ImportedRepository
		}
		if r.ImportFormat != "" {
			if e.ImportFormats == nil {
				e.ImportFormats = map[int]string{}
			}
			e.ImportFormats[i] = r.ImportFormat
		}
		if r.Resource != (sarif.Resource{}) {
			if e.Resources == nil {
				e.Resources = map[int]sarif.Resource{}
			}
			e.Resources[i] = r.Resource
		}
	}
	return e
}

// restoreUses puts back each result's `uses:` reference, the repository an imported result is
// about and the format it was read from, and the resource it names. An index past the results is
// ignored.
func (e *entry) restoreUses() {
	for i, uses := range e.Uses {
		if i >= 0 && i < len(e.Report.Results) {
			e.Report.Results[i].Uses = uses
		}
	}
	for i, repo := range e.ImportedRepositories {
		if i >= 0 && i < len(e.Report.Results) {
			e.Report.Results[i].ImportedRepository = repo
		}
	}
	for i, format := range e.ImportFormats {
		if i >= 0 && i < len(e.Report.Results) {
			e.Report.Results[i].ImportFormat = format
		}
	}
	for i, resource := range e.Resources {
		if i >= 0 && i < len(e.Report.Results) {
			e.Report.Results[i].Resource = resource
		}
	}
}

// restoreScores marks the results that carried a score when stored. An entry written before
// Scored existed lists none, and its non-zero scores are taken as present, which is the best
// reading of a score of 9.5 there is.
func (e *entry) restoreScores() {
	if len(e.Scored) == 0 {
		for i := range e.Report.Results {
			if e.Report.Results[i].Score != 0 {
				e.Report.Results[i].HasScore = true
			}
		}
		return
	}
	for _, i := range e.Scored {
		if i >= 0 && i < len(e.Report.Results) {
			e.Report.Results[i].HasScore = true
		}
	}
}

// Noop is a cache that stores nothing and always misses.
type Noop struct{}

// Get always misses.
func (Noop) Get(string) (sarif.Report, bool) { return sarif.Report{}, false }

// Put discards the report.
func (Noop) Put(string, sarif.Report) error { return nil }

// Memory is a process-lifetime in-memory cache (no TTL). Safe for concurrent use.
type Memory struct {
	mu sync.RWMutex
	m  map[string]sarif.Report
}

// NewMemory returns an empty in-memory cache.
func NewMemory() *Memory { return &Memory{m: make(map[string]sarif.Report)} }

// Get returns the cached report for key.
func (c *Memory) Get(key string) (sarif.Report, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	r, ok := c.m[key]
	return r, ok
}

// Put stores report under key.
func (c *Memory) Put(key string, report sarif.Report) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[key] = report
	return nil
}

// Local is a filesystem-backed cache with optional TTL expiry. Safe for concurrent use.
type Local struct {
	dir string
	ttl time.Duration
	now func() time.Time
	mu  sync.RWMutex
	// swept is the one sweep of expired entries a process makes, on its first write.
	swept sync.Once
}

// NewLocal returns a cache storing entries under dir. A ttl of 0 disables expiry.
func NewLocal(dir string, ttl time.Duration) *Local {
	return &Local{dir: dir, ttl: ttl, now: time.Now}
}

// ReadOnly returns a view of c that serves entries and stores none.
//
// For a run whose results should not be trusted by the next one, a pull request from a fork
// being the case that matters, where the code deciding what the scan sees is not the code the
// cache is meant to describe. Reading stays useful: the entries already there were written by
// runs that were trusted.
//
// A wrapper rather than a flag on Local so the guarantee is structural. A boolean checked inside
// Put is a boolean somebody can forget to check.
func ReadOnly(c Cache) Cache { return readOnly{c} }

type readOnly struct{ Cache }

// Describe reports the wrapped cache's description, marked read-only.
func (r readOnly) Describe() Description {
	d, _ := r.Cache.(Describer)
	if d == nil {
		return Description{ReadOnly: true}
	}
	out := d.Describe()
	out.ReadOnly = true
	return out
}

// GetStamped forwards to the wrapped cache where it can answer.
func (r readOnly) GetStamped(key string) (sarif.Report, time.Time, bool) {
	g, ok := r.Cache.(StampedGetter)
	if !ok {
		report, hit := r.Get(key)
		return report, time.Time{}, hit
	}
	return g.GetStamped(key)
}

// Put discards the report. Silently: a read-only cache is a deliberate configuration, not an
// error, and a scan that failed because it could not write a cache would be absurd.
func (readOnly) Put(string, sarif.Report) error { return nil }

// entrySuffix is the extension a cache entry is written with. It names what the bytes are: a
// gzipped JSON envelope.
const entrySuffix = ".json.gz"

// legacySuffix is what entries were called before they were compressed. Nothing reads these. The
// name was accurate when it was chosen and stopped being so when compression landed, but Put
// removes the one it is replacing, because the cache evicts nothing on its own and a file that
// is never read and never removed is a leak rather than a leftover.
const legacySuffix = ".json"

func (l *Local) pathFor(key string) string {
	return filepath.Join(l.dir, fileName(key)+entrySuffix)
}

func (l *Local) legacyPathFor(key string) string {
	return filepath.Join(l.dir, fileName(key)+legacySuffix)
}

// maxNameLen bounds a key stored under its own name, below the 255 bytes most file systems allow
// once the suffix is added.
const maxNameLen = 200

// fileName is the name an entry for key is stored under. A key for a component scoped with paths
// carries each path and its tree id after the "@", so it holds a separator and grows with the
// paths a descriptor declares. Such a key is stored under its SHA-256, prefixed "h" so it cannot
// be read as a plain key. Any other key is stored as itself, which keeps existing entries readable.
func fileName(key string) string {
	if key != "" && len(key) <= maxNameLen && plainName(key) {
		return key
	}
	sum := sha256.Sum256([]byte(key))
	return "h" + hex.EncodeToString(sum[:])
}

// plainName reports whether key is safe as a file name in any directory: letters, digits, "@",
// "-", "_" and ".", beginning with a letter or digit.
func plainName(key string) bool {
	for i, r := range key {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		case i > 0 && (r == '@' || r == '-' || r == '_' || r == '.'):
		default:
			return false
		}
	}
	return true
}

// Describe reports where this cache is and how long it keeps entries.
func (l *Local) Describe() Description { return Description{Dir: l.dir, TTL: l.ttl} }

// GetStamped returns the cached report for key and when it was written.
func (l *Local) GetStamped(key string) (sarif.Report, time.Time, bool) {
	e, ok := l.entryFor(key)
	if !ok {
		return sarif.Report{}, time.Time{}, false
	}
	return e.Report, e.StoredAt, true
}

// Get returns the cached report for key, missing on absence, unreadable data, or expiry.
func (l *Local) Get(key string) (sarif.Report, bool) {
	e, ok := l.entryFor(key)
	if !ok {
		return sarif.Report{}, false
	}
	return e.Report, true
}

func (l *Local) entryFor(key string) (entry, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()

	data, err := os.ReadFile(l.pathFor(key)) // #nosec G304 -- fileName admits no separator
	if err != nil {
		return entry{}, false
	}
	if data, err = gunzip(data); err != nil {
		return entry{}, false
	}
	var e entry
	if err := json.Unmarshal(data, &e); err != nil {
		return entry{}, false
	}
	e.restoreScores()
	e.restoreUses()
	if l.ttl > 0 && l.now().Sub(e.StoredAt) > l.ttl {
		return entry{}, false
	}
	return e, true
}

// Put stores report under key with the current timestamp.
func (l *Local) Put(key string, report sarif.Report) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if err := os.MkdirAll(l.dir, 0o750); err != nil {
		return err
	}
	data, err := json.Marshal(newEntry(report, l.now()))
	if err != nil {
		return err
	}
	packed, err := gzipBytes(data)
	if err != nil {
		return err
	}
	if err := os.WriteFile(l.pathFor(key), packed, 0o600); err != nil {
		return err
	}
	// Best-effort: this key's entry under the pre-compression name is now superseded and would
	// otherwise sit there forever. Failing to remove it is not worth failing a scan over.
	_ = os.Remove(l.legacyPathFor(key))
	l.swept.Do(l.sweep)
	return nil
}

// sweep removes the entries whose time to live has passed, once per process, on its first write.
//
// Expiry makes a read miss and nothing more, and a key carries the revision it describes, so a
// directory that is only ever read from and written to grows with every commit scanned, by entries
// no run will read again. On a write, because a read-only cache, the one a pull request from a fork
// gets, must not change what the next trusted run finds.
//
// The modification time picks the candidates, so an unexpired entry is never opened, and each is
// read before it is removed: the time the entry records is the one expiry is measured by, and an
// entry another run rewrote since is kept. Best-effort throughout: a directory that cannot be read
// is a cache that is not swept, not a failed scan. The caller holds the write lock.
func (l *Local) sweep() {
	if l.ttl <= 0 {
		return
	}
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		return
	}
	now := l.now()
	for _, de := range entries {
		name := de.Name()
		if de.IsDir() || (!strings.HasSuffix(name, entrySuffix) && !strings.HasSuffix(name, legacySuffix)) {
			continue
		}
		info, err := de.Info()
		if err != nil || now.Sub(info.ModTime()) <= l.ttl {
			continue
		}
		path := filepath.Join(l.dir, name)
		if strings.HasSuffix(name, entrySuffix) && !expiredAt(path, now, l.ttl) {
			continue
		}
		_ = os.Remove(path)
	}
}

// expiredAt reports whether the entry at path was stored more than ttl before now. An entry that
// cannot be read is expired too: a read would miss it all the same.
func expiredAt(path string, now time.Time, ttl time.Duration) bool {
	data, err := os.ReadFile(path) // #nosec G304 -- a name read from the cache's own directory
	if err != nil {
		return true
	}
	if data, err = gunzip(data); err != nil {
		return true
	}
	var e struct {
		StoredAt time.Time `json:"storedAt"`
	}
	if json.Unmarshal(data, &e) != nil {
		return true
	}
	return now.Sub(e.StoredAt) > ttl
}

// gzipBytes compresses an entry for storage.
//
// A cached entry is a whole SARIF report, which is repetitive by construction, a measured entry
// went from 375 KB to 60 KB, and a project with a few hundred of them is the difference between
// a cache that is cheap to keep and one that costs more to restore than the scan it saves.
func gzipBytes(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// gunzip decompresses an entry. Anything that does not decompress is a miss, like every other
// unreadable entry. The file is one Draugr wrote, so the only way it is not gzip is damage.
func gunzip(data []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer func() { _ = zr.Close() }()
	return io.ReadAll(zr)
}
