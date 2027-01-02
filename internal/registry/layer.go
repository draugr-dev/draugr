package registry

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// maxDocument bounds a manifest or an image config, which are read into memory. Registries
// themselves refuse a manifest over 4 MiB.
const maxDocument = 8 << 20

// Limits bound what Extract reads of a layer, which is somebody else's archive. Passing one is an
// error and never a shorter file: a program cut short would be read as one that lacks whatever was
// in the rest of it.
type Limits struct {
	// Download is the most bytes of the layer to fetch, as the registry stores it.
	Download int64
	// Unpacked is the most bytes the layer may hold once decompressed.
	Unpacked int64
	// File is the most bytes one extracted file may hold.
	File int64
	// Files is the most bytes written for all of them, counting a path the archive repeats each time.
	Files int64
}

// ErrLimit is a layer, or a file in it, larger than the caller allows.
var ErrLimit = errors.New("larger than the limit")

// Platform is the system an image is built for.
type Platform struct{ OS, Architecture string }

// Layer is one layer of an image.
type Layer struct {
	// DiffID is the digest of the layer before compression, which is how a scanner names the layer
	// it found a package in.
	DiffID string
	// Digest is the digest of the layer as the registry stores it.
	Digest string
	// Size is the size in bytes the manifest gives for the layer as stored.
	Size int64
}

// Image is one platform's image in a registry, opened for reading its layers.
type Image struct {
	// Layers are the image's layers, the lowest first.
	Layers []Layer

	client  *Client
	ref     Reference
	cred    Credential
	session session
}

type descriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
	Platform  *struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
	} `json:"platform"`
}

// Open reads the manifest and the config of the image ref names, for platform where ref names an
// index of several. It fetches no layer.
func (c *Client) Open(ctx context.Context, ref string, platform Platform) (*Image, error) {
	r, err := Parse(ref)
	if err != nil {
		return nil, err
	}
	img := &Image{client: c, ref: r}
	if img.cred, err = c.credential(ctx, r.Host); err != nil {
		return nil, fmt.Errorf("read the credential for %s: %w", r.Host, err)
	}
	if err := img.connect(ctx); err != nil {
		return nil, err
	}

	var manifest struct {
		Manifests []descriptor `json:"manifests"`
		Config    descriptor   `json:"config"`
		Layers    []descriptor `json:"layers"`
	}
	if err := img.document(ctx, "manifests", r.Reference, &manifest); err != nil {
		return nil, fmt.Errorf("read the manifest: %w", err)
	}
	if len(manifest.Manifests) > 0 {
		i := slices.IndexFunc(manifest.Manifests, func(d descriptor) bool {
			return d.Platform != nil && d.Platform.OS == platform.OS && d.Platform.Architecture == platform.Architecture
		})
		if i < 0 {
			return nil, fmt.Errorf("the image has no build for %s/%s", platform.OS, platform.Architecture)
		}
		digest := manifest.Manifests[i].Digest
		if err := isSHA256(digest); err != nil {
			return nil, fmt.Errorf("read the manifest for %s/%s: %w", platform.OS, platform.Architecture, err)
		}
		manifest.Manifests = nil
		if err := img.document(ctx, "manifests", digest, &manifest); err != nil {
			return nil, fmt.Errorf("read the manifest for %s/%s: %w", platform.OS, platform.Architecture, err)
		}
	}

	var config struct {
		RootFS struct {
			DiffIDs []string `json:"diff_ids"`
		} `json:"rootfs"`
	}
	err = isSHA256(manifest.Config.Digest)
	if err == nil {
		err = img.document(ctx, "blobs", manifest.Config.Digest, &config)
	}
	if err != nil {
		return nil, fmt.Errorf("read the image config: %w", err)
	}
	// The two lists pair by position, so one of another length pairs nothing with confidence.
	if len(config.RootFS.DiffIDs) != len(manifest.Layers) {
		return nil, fmt.Errorf("the manifest lists %d layers and the image config %d", len(manifest.Layers), len(config.RootFS.DiffIDs))
	}
	for i, l := range manifest.Layers {
		if err := errors.Join(isSHA256(l.Digest), isSHA256(config.RootFS.DiffIDs[i])); err != nil {
			return nil, fmt.Errorf("read layer %d of the image: %w", i+1, err)
		}
		img.Layers = append(img.Layers, Layer{DiffID: config.RootFS.DiffIDs[i], Digest: l.Digest, Size: l.Size})
	}
	return img, nil
}

// Extract fetches the layer diffID names and writes the regular files at paths into dir. It returns
// where each one went, keyed by the path asked for, without the ones the layer does not hold.
//
// A file is written under a number and never under a name from the archive, and a link is not
// followed, so nothing in the layer chooses where on this machine a file lands. The layer is read to
// its end before anything is returned, and held to both its digests: the one the registry stores it by,
// and diffID, the one the scanner found the programs under. The image's config only claims that the
// second belongs to the layer, so without it another layer's programs could answer for the scanned
// ones.
func (img *Image) Extract(ctx context.Context, diffID string, paths []string, dir string, limits Limits) (map[string]string, error) {
	i := slices.IndexFunc(img.Layers, func(l Layer) bool { return l.DiffID == diffID })
	if i < 0 {
		return nil, fmt.Errorf("the image has no layer %s", diffID)
	}
	layer := img.Layers[i]
	if layer.Size > limits.Download {
		return nil, fmt.Errorf("the layer is %d bytes: %w of %d", layer.Size, ErrLimit, limits.Download)
	}
	body, err := img.get(ctx, "blobs", layer.Digest)
	if err != nil {
		return nil, err
	}
	defer func() { _ = body.Close() }()

	sum, unpackedSum := sha256.New(), sha256.New()
	stored := io.TeeReader(&bounded{r: body, left: limits.Download, limit: limits.Download}, sum)
	out, err := extract(ctx, stored, unpackedSum, paths, dir, limits)
	if err == nil {
		// What follows the archive's end is still part of what the digest covers.
		_, err = io.Copy(io.Discard, stored)
	}
	if err == nil {
		err = matches256(layer.Digest, sum.Sum(nil))
	}
	if err == nil {
		err = matches256(diffID, unpackedSum.Sum(nil))
	}
	if err != nil {
		for _, f := range out {
			_ = os.Remove(f)
		}
		return nil, fmt.Errorf("read the layer %s: %w", layer.Digest, err)
	}
	return out, nil
}

// extract writes the wanted files of a layer's archive into dir. On an error it returns what it had
// written, for the caller to remove. unpackedSum is given the archive as it reads it.
func extract(ctx context.Context, stored io.Reader, unpackedSum io.Writer, paths []string, dir string, limits Limits) (map[string]string, error) {
	out := map[string]string{}
	archive, err := decompress(stored)
	if err != nil {
		return out, err
	}
	wanted := map[string]string{}
	for _, p := range paths {
		wanted[cleanPath(p)] = p
	}
	unpacked := io.TeeReader(&bounded{r: &during{ctx, archive}, left: limits.Unpacked, limit: limits.Unpacked}, unpackedSum)
	left := limits.Files
	tr := tar.NewReader(unpacked)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			// The padding after the last entry, so that a compressed layer is read to its checksum.
			_, err = io.Copy(io.Discard, unpacked)
			return out, err
		}
		if err != nil {
			return out, err
		}
		asked, ok := wanted[cleanPath(h.Name)]
		if !ok {
			continue
		}
		if sparse(h) {
			// A few bytes of archive can stand for any length of file, so no limit on what is read
			// limits what is written.
			return out, fmt.Errorf("%s is stored as a sparse file, which Draugr does not read", printed(asked))
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		if h.Size > limits.File {
			return out, fmt.Errorf("%s is %d bytes: %w of %d", printed(asked), h.Size, ErrLimit, limits.File)
		}
		if left -= h.Size; left < 0 {
			return out, fmt.Errorf("the files asked for: %w of %d bytes together", ErrLimit, limits.Files)
		}
		// An archive may name one path twice, and the last entry is the file a container sees.
		dst, seen := out[asked]
		if !seen {
			dst = filepath.Join(dir, strconv.Itoa(len(out)))
			out[asked] = dst
		}
		if err := writeFile(dst, tr); err != nil {
			return out, err
		}
	}
}

// printed is a path from an image as an error names it, with whatever a terminal or a Markdown page
// would act on percent-encoded.
func printed(p string) string { return (&url.URL{Path: p}).EscapedPath() }

// sparse reports whether an entry's holes are left out of the archive, in either form tar has for it.
func sparse(h *tar.Header) bool {
	if h.Typeflag == tar.TypeGNUSparse {
		return true
	}
	for k := range h.PAXRecords {
		if strings.HasPrefix(k, "GNU.sparse.") {
			return true
		}
	}
	return false
}

// during reads r until ctx ends, for input already here that ending a request would not stop.
type during struct {
	ctx context.Context
	r   io.Reader
}

func (d *during) Read(p []byte) (int, error) {
	if err := d.ctx.Err(); err != nil {
		return 0, err
	}
	return d.r.Read(p)
}

func writeFile(dst string, r io.Reader) error {
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- a numbered file in the caller's own directory
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	return errors.Join(err, f.Close())
}

// cleanPath is a path as an image's root sees it, so `./usr/bin/x`, `/usr/bin/x` and `usr/bin/x`
// are one file.
func cleanPath(p string) string { return path.Clean("/" + p) }

// decompress returns the archive inside a stored layer, told from its first bytes because a media
// type can name a compression the registry did not apply.
func decompress(r io.Reader) (io.Reader, error) {
	br := bufio.NewReader(r)
	magic, err := br.Peek(4)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	switch {
	case len(magic) >= 2 && magic[0] == 0x1f && magic[1] == 0x8b:
		return gzip.NewReader(br)
	case string(magic) == "\x28\xb5\x2f\xfd":
		return nil, errors.New("the layer is compressed with zstd, which Draugr does not read")
	default:
		return br, nil
	}
}

// bounded reads r and fails once it has given more than its limit, where io.LimitReader would end
// as though the input had.
type bounded struct {
	r           io.Reader
	left, limit int64
}

func (b *bounded) Read(p []byte) (int, error) {
	if int64(len(p)) > b.left+1 {
		p = p[:b.left+1]
	}
	n, err := b.r.Read(p)
	if int64(n) > b.left {
		return int(b.left), fmt.Errorf("%w of %d bytes", ErrLimit, b.limit)
	}
	b.left -= int64(n)
	return n, err
}

func (img *Image) connect(ctx context.Context) error {
	s, code, err := img.client.connect(ctx, img.ref, img.cred)
	if err != nil {
		return err
	}
	if code/100 != 2 {
		return img.refused(code)
	}
	img.session = s
	return nil
}

func (img *Image) refused(code int) error {
	return &StatusError{Code: code, Host: img.ref.Host, Anonymous: img.cred.empty()}
}

// document reads a JSON document of the image, held to its digest where ref is one.
func (img *Image) document(ctx context.Context, kind, ref string, into any) error {
	body, err := img.get(ctx, kind, ref)
	if err != nil {
		return err
	}
	defer func() { _ = body.Close() }()
	raw, err := io.ReadAll(&bounded{r: body, left: maxDocument, limit: maxDocument})
	if err != nil {
		return err
	}
	if strings.Contains(ref, ":") {
		sum := sha256.Sum256(raw)
		if err := matches256(ref, sum[:]); err != nil {
			return err
		}
	}
	return json.Unmarshal(raw, into)
}

// get requests a manifest or a blob, connecting again once when the registry no longer accepts the
// token, since one lasts minutes and a large layer can outlive it.
func (img *Image) get(ctx context.Context, kind, ref string) (io.ReadCloser, error) {
	for retried := false; ; retried = true {
		u := img.session.scheme + "://" + img.ref.Host + "/v2/" + img.ref.Repository + "/" + kind + "/" + ref
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		if kind == "manifests" {
			req.Header.Set("Accept", manifestTypes)
		}
		if img.session.authz != "" {
			// Dropped on a redirect to another service (checkRedirect), which is where a registry
			// commonly sends a blob request.
			req.Header.Set("Authorization", img.session.authz)
		}
		resp, err := img.client.do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode/100 == 2 {
			return resp.Body, nil
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized || retried {
			return nil, img.refused(resp.StatusCode)
		}
		if err := img.connect(ctx); err != nil {
			return nil, err
		}
	}
}

// matches256 reports whether sum is the digest want names. A digest of another algorithm is
// refused, because content nobody checked is not the image's.
func matches256(want string, sum []byte) error {
	if err := isSHA256(want); err != nil {
		return err
	}
	if got := "sha256:" + hex.EncodeToString(sum); got != want {
		return fmt.Errorf("the content's digest is %s, not %s", got, want)
	}
	return nil
}

// isSHA256 refuses anything else in a digest's place. It goes into an address and into messages, so
// one that is refused is not repeated.
func isSHA256(digest string) error {
	if hexed, ok := strings.CutPrefix(digest, "sha256:"); !ok || len(hexed) != 64 || strings.Trim(hexed, "0123456789abcdef") != "" {
		return errors.New("a digest is not a sha256 digest")
	}
	return nil
}
