package feeds

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// DebianTracker is Debian's security tracker, read for the flaws it rates unimportant: ones that, in
// its words, do not affect the Debian binary package(s). Nothing reads it unless a descriptor sets
// config.exploitability.debianTracker.
const DebianTracker Name = "debian-tracker"

// debianTrackerURL is the tracker's whole database as JSON: about 105 MB, or 18 MB compressed,
// keyed by source package, then CVE, then release.
const debianTrackerURL = "https://security-tracker.debian.org/tracker/data/json"

// debianSupportURL is where the debian-security-support package publishes, for each release by its
// number, the source packages whose security support is limited or ended early. A var so tests can
// point it at a stub.
var debianSupportURL = "https://salsa.debian.org/debian/debian-security-support/-/raw/master/security-support.deb"

// debianReleases maps a release's codename, as the tracker names it, to its major version, as the
// security-support lists and an image's os-release name it. Neither file maps one to the other, so
// the table is kept here. A codename it lacks, such as sid, which has no security support, or a
// release named after this was written, is left out of the index, and no finding of it is lowered.
var debianReleases = map[string]string{
	"bullseye": "11",
	"bookworm": "12",
	"trixie":   "13",
	"forky":    "14",
	"duke":     "15",
}

func init() {
	sources[DebianTracker] = source{
		url:        debianTrackerURL,
		file:       string(DebianTracker) + ".json",
		index:      indexDebianTracker,
		acceptGzip: true,
		describe:   "Debian security tracker, with each release's security-support list from salsa.debian.org",
		publisher:  "Debian",
		licenseURL: "https://security-team.debian.org/security_tracker.html",
	}
}

// DebianIndex is what the cache keeps of the tracker: for each release it covers, every source
// package and CVE the tracker rates unimportant, with the versions of the source package the release
// ships in its suites. Sources Debian lists without full security support for the release are
// already left out.
type DebianIndex struct {
	// Releases maps each release the index covers, by major version, "13", to its codename.
	Releases map[string]string `json:"releases"`
	// Unimportant is keyed by codename, source package and CVE.
	Unimportant map[string]map[string]map[string][]string `json:"unimportant"`
}

// ReadDebianIndex reads the index a fetch wrote at path, or a copy somebody handed over. A missing,
// unreadable or empty index is an error: an index with no ratings in it lowers nothing and would
// read as a tracker that had nothing to say.
func ReadDebianIndex(path string) (DebianIndex, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- a path under the feed cache, or one the operator named
	if err != nil {
		return DebianIndex{}, errors.New("no Debian tracker index")
	}
	var out DebianIndex
	if err := json.Unmarshal(data, &out); err != nil {
		return DebianIndex{}, errors.New("the Debian tracker index cannot be read")
	}
	if len(out.Releases) == 0 || len(out.Unimportant) == 0 {
		return DebianIndex{}, errors.New("the Debian tracker index lists no ratings")
	}
	return out, nil
}

// trackerRelease is one release's entry for one CVE in the tracker's JSON.
type trackerRelease struct {
	Urgency string `json:"urgency"`
	// Repositories maps each suite of the release to the version of the source package it ships:
	// "trixie" and "trixie-security".
	Repositories map[string]string `json:"repositories"`
}

// trackerCVE is one CVE's entry under a source package in the tracker's JSON.
type trackerCVE struct {
	Releases map[string]trackerRelease `json:"releases"`
}

// indexDebianTracker reads the tracker's JSON at path and returns the index the cache keeps.
//
// Each release the tracker covers and debianReleases names has its security-support list fetched,
// and a source the list marks limited or non-supported is left out: the tracker documents that it
// rates a flaw unimportant for a package outside security support too, where the rating means
// "not supported" rather than "not affected". A list that cannot be fetched or read fails the whole
// fetch, so the cache never holds ratings for a release whose exceptions are unknown.
func indexDebianTracker(ctx context.Context, client *http.Client, path string) ([]byte, error) {
	all, err := readTrackerUnimportant(path)
	if err != nil {
		return nil, err
	}
	out := DebianIndex{Releases: map[string]string{}, Unimportant: map[string]map[string]map[string][]string{}}
	codenames := make([]string, 0, len(all))
	for codename := range all {
		codenames = append(codenames, codename)
	}
	sort.Strings(codenames)
	for _, codename := range codenames {
		number, ok := debianReleases[codename]
		if !ok {
			continue
		}
		body, err := get(ctx, client, debianSupportURL+number)
		if err != nil {
			return nil, fmt.Errorf("fetch Debian's security-support list for %s: %w", codename, err)
		}
		support, err := parseSupportList(body)
		if err != nil {
			return nil, fmt.Errorf("read Debian's security-support list for %s: %w", codename, err)
		}
		kept := map[string]map[string][]string{}
		for src, cves := range all[codename] {
			if !support.excludes(src) {
				kept[src] = cves
			}
		}
		out.Releases[number] = codename
		if len(kept) > 0 {
			out.Unimportant[codename] = kept
		}
	}
	if len(out.Unimportant) == 0 {
		return nil, errors.New("the tracker rates nothing unimportant for any release Draugr reads")
	}
	return json.Marshal(out)
}

// readTrackerUnimportant reads the tracker's JSON at path, compressed or not, one source package at
// a time, and keeps every rating of unimportant, keyed by codename, source package and CVE, with the
// versions the release's suites ship, sorted.
func readTrackerUnimportant(path string) (map[string]map[string]map[string][]string, error) {
	f, err := os.Open(path) // #nosec G304 -- a temporary file the fetch wrote
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	r, err := openMaybeGzip(f)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("not the tracker's JSON: want an object of source packages")
	}
	out := map[string]map[string]map[string][]string{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		src, _ := tok.(string)
		var cves map[string]trackerCVE
		if err := dec.Decode(&cves); err != nil {
			return nil, fmt.Errorf("%s: %w", src, err)
		}
		for cve, entry := range cves {
			for codename, rel := range entry.Releases {
				if rel.Urgency != "unimportant" || len(rel.Repositories) == 0 {
					continue
				}
				versions := make([]string, 0, len(rel.Repositories))
				for _, v := range rel.Repositories {
					if v != "" && !slices.Contains(versions, v) {
						versions = append(versions, v)
					}
				}
				sort.Strings(versions)
				if out[codename] == nil {
					out[codename] = map[string]map[string][]string{}
				}
				if out[codename][src] == nil {
					out[codename][src] = map[string][]string{}
				}
				out[codename][src][cve] = versions
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	return out, nil
}

// openMaybeGzip reads r, decompressing it where it starts with gzip's magic number, bounded by
// maxArchiveBytes either way, since a compressed body can expand to far more than it weighed.
func openMaybeGzip(r io.Reader) (io.Reader, error) {
	br := bufio.NewReader(r)
	magic, _ := br.Peek(2)
	var in io.Reader = br
	if bytes.Equal(magic, []byte{0x1f, 0x8b}) {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, err
		}
		in = zr
	}
	return &boundedReader{r: in, left: maxArchiveBytes}, nil
}

// boundedReader fails a read past its limit, where io.LimitReader would end it quietly and a JSON
// decoder would then report a truncated document rather than an oversized one.
type boundedReader struct {
	r    io.Reader
	left int64
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, fmt.Errorf("the tracker's data is larger than %d MiB", maxArchiveBytes>>20)
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.r.Read(p)
	b.left -= int64(n)
	return n, err
}

// supportList is one release's security-support list: the patterns of the source packages whose
// support is limited or ended, and of those it marks supported, which overrule them, as the
// package's own check-support-status reads them.
type supportList struct {
	unsupported, supported []*regexp.Regexp
}

// parseSupportList reads a security-support list. Each line that is not a comment names a source
// package, or a pattern for several such as `golang.*`, matched whole, and its status: limited,
// non-supported or supported. A status it does not know fails the list rather than being guessed
// at, which also refuses a body that is not the list at all.
func parseSupportList(body []byte) (supportList, error) {
	var out supportList
	for i, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return supportList{}, fmt.Errorf("line %d names no status", i+1)
		}
		re, err := regexp.Compile("^(?:" + fields[0] + ")$")
		if err != nil {
			return supportList{}, fmt.Errorf("line %d: %w", i+1, err)
		}
		switch fields[1] {
		case "limited", "non-supported":
			out.unsupported = append(out.unsupported, re)
		case "supported":
			out.supported = append(out.supported, re)
		default:
			return supportList{}, fmt.Errorf("line %d has status %q", i+1, fields[1])
		}
	}
	return out, nil
}

// excludes reports whether src is a source package the list marks limited or non-supported, and no
// supported entry overrules it.
func (l supportList) excludes(src string) bool {
	matches := func(res []*regexp.Regexp) bool {
		for _, re := range res {
			if re.MatchString(src) {
				return true
			}
		}
		return false
	}
	return matches(l.unsupported) && !matches(l.supported)
}
