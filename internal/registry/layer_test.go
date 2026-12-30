package registry

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var linux = Platform{"linux", "amd64"}

var roomy = Limits{Download: 1 << 20, Unpacked: 1 << 20, File: 1 << 20, Files: 1 << 20}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

type entry struct {
	name, body string
	kind       byte
}

func tarOf(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Mode: 0o755, Typeflag: e.kind}
		if e.kind == 0 {
			h.Typeflag, h.Size = tar.TypeReg, int64(len(e.body))
		} else {
			h.Linkname = e.body
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if e.kind == 0 {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func gzipped(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// imageServer serves blobs and manifests by digest or tag, from what a test puts in it.
type imageServer struct {
	content map[string][]byte // "manifests/1.0", "blobs/sha256:…"
	expire  int               // answer 401 to this many requests that carry a token
	tokens  int
	// redirect is where a request for a path is sent instead of being answered.
	redirect map[string]string
	srv      *httptest.Server
}

func newImageServer(t *testing.T) *imageServer {
	t.Helper()
	s := &imageServer{content: map[string][]byte{}}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/token" {
			s.tokens++
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "granted"})
			return
		}
		refuse := req.Header.Get("Authorization") != "Bearer granted"
		if !refuse && req.Method == http.MethodGet && s.expire > 0 {
			s.expire--
			refuse = true
		}
		if refuse {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+s.srv.URL+`/token"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if to := s.redirect[strings.TrimPrefix(req.URL.Path, "/v2/acme/web/")]; to != "" {
			w.Header().Set("Location", to)
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		body, ok := s.content[strings.TrimPrefix(req.URL.Path, "/v2/acme/web/")]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *imageServer) blob(b []byte) descriptor {
	d := descriptor{Digest: digestOf(b), Size: int64(len(b))}
	s.content["blobs/"+d.Digest] = b
	return d
}

func (s *imageServer) manifest(t *testing.T, tag string, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	s.content["manifests/"+digestOf(b)] = b
	if tag != "" {
		s.content["manifests/"+tag] = b
	}
	return digestOf(b)
}

// image publishes one platform's image under tag and returns its manifest's digest. Each layer is
// given as its archive and as the registry stores it.
func (s *imageServer) image(t *testing.T, tag string, layers ...[2][]byte) string {
	t.Helper()
	var ids []string
	descs := []descriptor{}
	for _, l := range layers {
		ids = append(ids, digestOf(l[0]))
		descs = append(descs, s.blob(l[1]))
	}
	config, err := json.Marshal(map[string]any{"rootfs": map[string]any{"diff_ids": ids}})
	if err != nil {
		t.Fatal(err)
	}
	return s.manifest(t, tag, map[string]any{"config": s.blob(config), "layers": descs})
}

func (s *imageServer) ref(tag string) string {
	sep := ":"
	if strings.HasPrefix(tag, "sha256:") {
		sep = "@"
	}
	return strings.TrimPrefix(s.srv.URL, "http://") + "/acme/web" + sep + tag
}

func (s *imageServer) open(t *testing.T, tag string) *Image {
	t.Helper()
	img, err := anonymous().Open(context.Background(), s.ref(tag), linux)
	if err != nil {
		t.Fatal(err)
	}
	return img
}

func anonymous() *Client {
	return &Client{Credential: func(context.Context, string) (Credential, error) { return Credential{}, nil }}
}

func TestExtractWritesOnlyTheFilesAskedFor(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside")
	raw := tarOf(t,
		entry{name: "./usr/bin/gosu", body: "older"},
		entry{name: "usr/bin/gosu", body: "the program"},
		entry{name: "usr/bin/other", body: "not asked for"},
		entry{name: "usr/bin/link", body: outside, kind: tar.TypeSymlink},
		entry{name: "../../escape", body: "climbs out"},
	)
	for name, stored := range map[string][]byte{"gzip": gzipped(t, raw), "plain": raw} {
		t.Run(name, func(t *testing.T) {
			s := newImageServer(t)
			s.image(t, "1.0", [2][]byte{raw, stored})
			dir := t.TempDir()
			got, err := s.open(t, "1.0").Extract(context.Background(), digestOf(raw),
				[]string{"usr/bin/gosu", "/usr/bin/link", "../../escape", "usr/bin/absent"}, dir, roomy)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 2 {
				t.Fatalf("extracted %v, want the program and the climbing path", got)
			}
			for asked, f := range got {
				if filepath.Dir(f) != dir {
					t.Errorf("%s was written to %s, outside %s", asked, f, dir)
				}
			}
			if b, err := os.ReadFile(got["usr/bin/gosu"]); err != nil || string(b) != "the program" {
				t.Errorf("read %q, %v; want the archive's last entry for the path", b, err)
			}
			if files, _ := os.ReadDir(dir); len(files) != 2 {
				t.Errorf("%d files in the directory, want 2", len(files))
			}
		})
	}
}

func TestOpenPicksThePlatform(t *testing.T) {
	s := newImageServer(t)
	arm, amd := tarOf(t, entry{name: "arm"}), tarOf(t, entry{name: "amd"})
	index := func(digest, arch string) map[string]any {
		return map[string]any{"digest": digest, "platform": map[string]string{"os": "linux", "architecture": arch}}
	}
	digest := s.manifest(t, "1.0", map[string]any{"manifests": []any{
		index(s.image(t, "", [2][]byte{arm, arm}), "arm64"),
		index(s.image(t, "", [2][]byte{amd, amd}), "amd64"),
	}})
	for _, tag := range []string{"1.0", digest} {
		if img := s.open(t, tag); len(img.Layers) != 1 || img.Layers[0].DiffID != digestOf(amd) {
			t.Errorf("%s opened %+v, want the amd64 image's layer", tag, img.Layers)
		}
	}
	if _, err := anonymous().Open(context.Background(), s.ref("1.0"), Platform{"linux", "s390x"}); err == nil || !strings.Contains(err.Error(), "linux/s390x") {
		t.Errorf("err = %v, want it to name the platform the image lacks", err)
	}
}

func TestExtractRefusesALayerPastALimit(t *testing.T) {
	raw := tarOf(t, entry{name: "app", body: strings.Repeat("a", 64<<10)})
	stored := gzipped(t, raw)
	for name, limits := range map[string]Limits{
		"download": {Download: int64(len(stored)) - 1, Unpacked: 1 << 20, File: 1 << 20, Files: 1 << 20},
		"unpacked": {Download: 1 << 20, Unpacked: 32 << 10, File: 1 << 20, Files: 1 << 20},
		"together": {Download: 1 << 20, Unpacked: 1 << 20, File: 1 << 20, Files: 1 << 10},
		"file":     {Download: 1 << 20, Unpacked: 1 << 20, File: 1 << 10, Files: 1 << 20},
	} {
		t.Run(name, func(t *testing.T) {
			s := newImageServer(t)
			s.image(t, "1.0", [2][]byte{raw, stored})
			dir := t.TempDir()
			_, err := s.open(t, "1.0").Extract(context.Background(), digestOf(raw), []string{"app"}, dir, limits)
			if !errors.Is(err, ErrLimit) {
				t.Errorf("err = %v, want ErrLimit", err)
			}
			if left, _ := os.ReadDir(dir); len(left) != 0 {
				t.Errorf("%d files left behind by a refused layer", len(left))
			}
		})
	}
}

func TestExtractHoldsTheDownloadToItsLimitWhateverTheManifestSays(t *testing.T) {
	raw := tarOf(t, entry{name: "app", body: strings.Repeat("a", 8<<10)})
	s := newImageServer(t)
	s.image(t, "1.0", [2][]byte{raw, raw})
	img := s.open(t, "1.0")
	img.Layers[0].Size = 1
	_, err := img.Extract(context.Background(), digestOf(raw), []string{"app"}, t.TempDir(), Limits{Download: 1 << 10, Unpacked: 1 << 20, File: 1 << 20, Files: 1 << 20})
	if !errors.Is(err, ErrLimit) {
		t.Errorf("err = %v, want ErrLimit", err)
	}
}

func TestContentThatIsNotWhatItsDigestNamesIsRefused(t *testing.T) {
	raw, other := tarOf(t, entry{name: "app", body: "a"}), tarOf(t, entry{name: "app", body: "b"})
	s := newImageServer(t)
	digest := s.image(t, "1.0", [2][]byte{raw, raw})
	img := s.open(t, "1.0")

	s.content["blobs/"+digestOf(raw)] = other
	dir := t.TempDir()
	if _, err := img.Extract(context.Background(), digestOf(raw), []string{"app"}, dir, roomy); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Errorf("err = %v, want the layer refused for its digest", err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Error("a file from a layer that failed its digest was left behind")
	}

	s.content["manifests/"+digest] = []byte(`{}`)
	if _, err := anonymous().Open(context.Background(), s.ref(digest), linux); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Errorf("err = %v, want the manifest refused for its digest", err)
	}
	if err := matches256("sha512:abc", nil); err == nil {
		t.Error("a digest nobody checks was accepted")
	}
}

func TestALayerThatCannotBeReadIsAnError(t *testing.T) {
	raw := tarOf(t, entry{name: "app", body: strings.Repeat("a", 4<<10)})
	whole := gzipped(t, raw)
	for name, c := range map[string]struct {
		stored []byte
		want   string
	}{
		"zstd":        {[]byte("\x28\xb5\x2f\xfd rest"), "zstd"},
		"cut gzip":    {whole[:len(whole)/2], "unexpected EOF"},
		"cut archive": {raw[:2<<10], "unexpected EOF"},
		"bad gzip":    {[]byte("\x1f\x8bnot gzip at all"), "gzip"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newImageServer(t)
			s.image(t, "1.0", [2][]byte{raw, c.stored})
			_, err := s.open(t, "1.0").Extract(context.Background(), digestOf(raw), []string{"app"}, t.TempDir(), roomy)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want it to say %q", err, c.want)
			}
		})
	}
	s := newImageServer(t)
	s.image(t, "1.0", [2][]byte{raw, raw})
	if _, err := s.open(t, "1.0").Extract(context.Background(), "sha256:none", nil, t.TempDir(), roomy); err == nil {
		t.Error("a layer the image does not have was read")
	}
}

func TestAnExpiredTokenIsRenewedOnce(t *testing.T) {
	raw := tarOf(t, entry{name: "app", body: "a"})
	s := newImageServer(t)
	s.image(t, "1.0", [2][]byte{raw, raw})
	img := s.open(t, "1.0")
	s.tokens, s.expire = 0, 1
	if _, err := img.Extract(context.Background(), digestOf(raw), []string{"app"}, t.TempDir(), roomy); err != nil || s.tokens != 1 {
		t.Errorf("err = %v after %d new tokens, want one token and no error", err, s.tokens)
	}
	s.expire = 2
	_, err := img.Extract(context.Background(), digestOf(raw), []string{"app"}, t.TempDir(), roomy)
	var refused *StatusError
	if !errors.As(err, &refused) || refused.Code != http.StatusUnauthorized {
		t.Errorf("err = %v, want the registry's refusal", err)
	}
}

func TestOpenSaysWhyAnImageCannotBeRead(t *testing.T) {
	s := newImageServer(t)
	raw := tarOf(t)
	config := s.blob([]byte(`{"rootfs":{"diff_ids":[]}}`))
	s.manifest(t, "uneven", map[string]any{"config": config, "layers": []descriptor{s.blob(raw)}})
	s.manifest(t, "no-config", map[string]any{"config": descriptor{Digest: digestOf([]byte("gone"))}})
	s.manifest(t, "no-build", map[string]any{"manifests": []any{map[string]any{
		"digest": digestOf([]byte("gone")), "platform": map[string]string{"os": "linux", "architecture": "amd64"},
	}}})
	s.content["manifests/large"] = bytes.Repeat([]byte(" "), maxDocument+1)
	for tag, want := range map[string]string{
		"absent": "404", "uneven": "1 layers", "no-config": "image config", "no-build": "linux/amd64", "large": "limit",
	} {
		if _, err := anonymous().Open(context.Background(), s.ref(tag), linux); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want it to say %q", tag, err, want)
		}
	}
	if _, err := anonymous().Open(context.Background(), "@sha256:abc", linux); err == nil {
		t.Error("a reference naming no image was opened")
	}
	broken := &Client{Credential: func(context.Context, string) (Credential, error) { return Credential{}, errors.New("helper failed") }}
	if _, err := broken.Open(context.Background(), s.ref("1.0"), linux); err == nil || !strings.Contains(err.Error(), "helper failed") {
		t.Errorf("err = %v, want the credential's failure", err)
	}
}

// Every copy of a repeated path is written, so each counts.
func TestARepeatedPathCountsEachTimeItIsWritten(t *testing.T) {
	body := strings.Repeat("a", 4<<10)
	raw := tarOf(t, entry{name: "app", body: body}, entry{name: "app", body: body}, entry{name: "app", body: body})
	s := newImageServer(t)
	s.image(t, "1.0", [2][]byte{raw, raw})
	limits := roomy
	limits.Files = 10 << 10
	if _, err := s.open(t, "1.0").Extract(t.Context(), digestOf(raw), []string{"app"}, t.TempDir(), limits); !errors.Is(err, ErrLimit) {
		t.Errorf("err = %v, want ErrLimit", err)
	}
}

// A sparse entry declares a length the archive does not hold, so it is refused by kind.
func TestASparseFileIsRefused(t *testing.T) {
	for name, h := range map[string]*tar.Header{
		"old GNU": {Typeflag: tar.TypeGNUSparse},
		"PAX":     {Typeflag: tar.TypeReg, PAXRecords: map[string]string{"GNU.sparse.realsize": "1099511627776"}},
	} {
		if !sparse(h) {
			t.Errorf("%s: not seen as sparse", name)
		}
	}
	if sparse(&tar.Header{Typeflag: tar.TypeReg, PAXRecords: map[string]string{"mtime": "1"}}) {
		t.Error("an ordinary file is taken for a sparse one")
	}

	// archive/tar writes no sparse entry, so an ordinary header is turned into one: 1 MiB, all hole.
	raw := tarOf(t, entry{name: "app", body: ""})
	copy(raw[257:265], "ustar  \x00")
	raw[156] = tar.TypeGNUSparse
	copy(raw[386:], "00004000000\x0000000000000\x00") // one part, of no length, at the end
	copy(raw[483:], "00004000000\x00")                // the length once written
	copy(raw[148:156], "        ")
	sum := 0
	for _, b := range raw[:512] {
		sum += int(b)
	}
	copy(raw[148:156], fmt.Sprintf("%06o\x00 ", sum))
	if h, err := tar.NewReader(bytes.NewReader(raw)).Next(); err != nil || h.Size != 1<<20 {
		t.Fatalf("header %+v, %v; want a sparse file of 1 MiB", h, err)
	}
	s := newImageServer(t)
	s.image(t, "1.0", [2][]byte{raw, raw})
	dir := t.TempDir()
	if _, err := s.open(t, "1.0").Extract(t.Context(), digestOf(raw), []string{"app"}, dir, roomy); err == nil || !strings.Contains(err.Error(), "sparse") {
		t.Errorf("err = %v, want the sparse file refused", err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Error("a sparse file was written")
	}
}

// The config says which content a layer holds, and an image's author writes the config.
func TestALayerThatIsNotTheOneTheConfigNamesIsRefused(t *testing.T) {
	scanned, other := tarOf(t, entry{name: "app", body: "a"}), tarOf(t, entry{name: "app", body: "b"})
	s := newImageServer(t)
	s.image(t, "1.0", [2][]byte{scanned, gzipped(t, other)})
	dir := t.TempDir()
	if _, err := s.open(t, "1.0").Extract(t.Context(), digestOf(scanned), []string{"app"}, dir, roomy); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Errorf("err = %v, want the layer refused", err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Error("a program from another layer was left behind")
	}
}

func TestExtractStopsWhenItsTimeIsUp(t *testing.T) {
	raw := tarOf(t, entry{name: "app", body: "a"})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := extract(ctx, bytes.NewReader(raw), io.Discard, []string{"app"}, t.TempDir(), roomy); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want it to stop", err)
	}
}

func TestADigestOfAnotherKindIsRefusedBeforeItIsFetched(t *testing.T) {
	s := newImageServer(t)
	s.manifest(t, "config", map[string]any{"config": descriptor{Digest: "latest"}})
	s.manifest(t, "child", map[string]any{"manifests": []any{map[string]any{
		"digest": "latest", "platform": map[string]string{"os": "linux", "architecture": "amd64"}}}})
	const forged = "sha256:\x1b[2J[x](http://evil.example)/../../other"
	raw := tarOf(t)
	config := s.blob([]byte(`{"rootfs":{"diff_ids":["` + digestOf(raw) + `"]}}`))
	s.manifest(t, "layer", map[string]any{"config": config, "layers": []descriptor{{Digest: forged}}})
	forgedID, _ := json.Marshal(map[string]any{"rootfs": map[string]any{"diff_ids": []string{forged}}})
	s.manifest(t, "layer-content", map[string]any{"config": s.blob(forgedID), "layers": []descriptor{s.blob(raw)}})
	for _, tag := range []string{"config", "child", "layer", "layer-content"} {
		if _, err := anonymous().Open(t.Context(), s.ref(tag), linux); err == nil || !strings.Contains(err.Error(), "not a sha256 digest") || strings.Contains(err.Error(), "evil") {
			t.Errorf("%s: err = %v, want the digest refused", tag, err)
		}
	}
}

// A signed storage address is a credential for as long as it lasts, and this error goes in reports.
func TestAFailedDownloadDoesNotPrintTheAddressItWasSentTo(t *testing.T) {
	raw := tarOf(t, entry{name: "app", body: "a"})
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	for name, location := range map[string]string{
		"nobody answers": gone.URL + "/blob?X-Amz-Signature=s3cret",
		"not an address": "http://[::1/blob?X-Amz-Signature=s3cret",
	} {
		t.Run(name, func(t *testing.T) {
			s := newImageServer(t)
			s.image(t, "1.0", [2][]byte{raw, raw})
			s.redirect = map[string]string{"blobs/" + digestOf(raw): location}
			_, err := s.open(t, "1.0").Extract(t.Context(), digestOf(raw), []string{"app"}, t.TempDir(), roomy)
			if err == nil || strings.Contains(err.Error(), "s3cret") || !strings.Contains(err.Error(), strings.TrimPrefix(s.srv.URL, "http://")) {
				t.Errorf("err = %v, want the registry named and no signature", err)
			}
		})
	}
}

func TestACredentialStaysWithTheServiceItIsFor(t *testing.T) {
	for _, c := range []struct {
		from, to string
		kept     bool
	}{
		{"https://r.example/v2/", "https://r.example/other", true},
		{"http://r.example/v2/", "https://r.example/v2/", true},
		{"https://r.example/v2/", "http://r.example/v2/", false},
		{"https://r.example/v2/", "https://r.example:8443/v2/", false},
		{"https://r.example/v2/", "https://cdn.r.example/v2/", false},
	} {
		from, _ := http.NewRequest(http.MethodGet, c.from, nil)
		to, _ := http.NewRequest(http.MethodGet, c.to, nil)
		to.Header.Set("Authorization", "Bearer x")
		if err := checkRedirect(to, []*http.Request{from}); err != nil {
			t.Fatal(err)
		}
		if got := to.Header.Get("Authorization") != ""; got != c.kept {
			t.Errorf("%s to %s: kept %v, want %v", c.from, c.to, got, c.kept)
		}
	}
	post := httptest.NewRequest(http.MethodPost, "https://auth.example/token", nil)
	if err := checkRedirect(httptest.NewRequest(http.MethodPost, "https://other.example/token", nil), []*http.Request{post}); err == nil {
		t.Error("an identity token is sent on to another service")
	}
	if err := checkRedirect(httptest.NewRequest(http.MethodPost, "https://auth.example/v2/token", nil), []*http.Request{post}); err != nil {
		t.Errorf("a redirect within the service is refused: %v", err)
	}
	if err := checkRedirect(httptest.NewRequest(http.MethodGet, "/", nil), make([]*http.Request, 10)); err == nil {
		t.Error("redirects are followed without end")
	}
}
