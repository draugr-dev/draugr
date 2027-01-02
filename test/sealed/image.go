package sealed

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ServedImage is the reference a scenario's image/ tree is served under, for a descriptor to name.
func ServedImage(scenario string) string { return ServedAddr + "/" + scenario + ":1.0" }

// ServeImage writes the scenario's image/ tree, with its programs built into it, into served as
// ServedImage(s.Name). It does nothing for a scenario with neither.
func (s Scenario) ServeImage(served string) error {
	src := filepath.Join(s.Dir, "image")
	_, err := os.Stat(src)
	missing := errors.Is(err, fs.ErrNotExist)
	if len(s.Expected.Programs) == 0 {
		if missing {
			return nil
		}
		return WriteServedImage(served, s.Name, "1.0", src)
	}
	work, err := os.MkdirTemp("", "sealed-image-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(work) }()
	tree := filepath.Join(work, "image")
	if err := s.CopyIfPresent("image", tree); err != nil {
		return err
	}
	for i, p := range s.Expected.Programs {
		repo := filepath.Join(work, fmt.Sprint("repo", i))
		if err := CopyTree(filepath.Join(filepath.Dir(s.Dir), p.Scenario, "repo"), repo); err != nil {
			return err
		}
		if err := buildProgram(repo, filepath.Join(tree, filepath.FromSlash(p.Path)), p.Stripped); err != nil {
			return fmt.Errorf("%s: build %s: %w", s.Name, p.Path, err)
		}
	}
	return WriteServedImage(served, s.Name, "1.0", tree)
}

// buildProgram builds the main package at the root of repo for the served image's platform, from
// its vendored modules, so nothing is fetched. -trimpath keeps the build's own directory, which is
// new on every run, out of the program and so out of the layer's digest.
func buildProgram(repo, out string, stripped bool) error {
	args := []string{"build", "-mod=vendor", "-trimpath", "-buildvcs=false"}
	if stripped {
		args = append(args, "-ldflags=-s -w")
	}
	cmd := exec.Command("go", append(args, "-o", out, ".")...) // #nosec G204 -- literal flags and the harness's own paths
	cmd.Dir = repo
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=", "GOWORK=off")
	if msg, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w\n%s", err, msg)
	}
	return nil
}

// ServedLayer is the digest, before compression, of the layer of the image served as
// ServedImage(s.Name), or "" where none was. For a golden, which cannot hold the digest of a layer
// with a built program in it: the program differs with the Go that built it.
func (s Scenario) ServedLayer(served string) (string, error) {
	dir := filepath.Join(served, "v2", filepath.FromSlash(s.Name))
	var manifest struct {
		Config struct {
			Digest string `json:"digest"`
		} `json:"config"`
	}
	var config struct {
		RootFS struct {
			DiffIDs []string `json:"diff_ids"`
		} `json:"rootfs"`
	}
	raw, err := os.ReadFile(filepath.Join(dir, "manifests", "1.0")) // #nosec G304 -- under the test's work directory
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err == nil {
		err = json.Unmarshal(raw, &manifest)
	}
	if err == nil {
		raw, err = os.ReadFile(filepath.Join(dir, "blobs", manifest.Config.Digest)) // #nosec G304 -- as above
	}
	if err == nil {
		err = json.Unmarshal(raw, &config)
	}
	if err != nil {
		return "", err
	}
	if len(config.RootFS.DiffIDs) != 1 {
		return "", fmt.Errorf("%s: the served image has %d layers, want one", s.Name, len(config.RootFS.DiffIDs))
	}
	return config.RootFS.DiffIDs[0], nil
}

// WriteServedImage writes the tree under src as a single-layer linux/amd64 OCI image into served,
// laid out the way ServedHandler answers the registry API: the manifest under
// /v2/<name>/manifests/<tag> and each blob under /v2/<name>/blobs/<digest>. The layer is written
// with fixed timestamps and owners, so the image, and every digest a report records, is the same
// on every run.
func WriteServedImage(served, name, tag, src string) error {
	layer, diffID, err := layerOf(src)
	if err != nil {
		return err
	}
	config, err := json.Marshal(map[string]any{
		"architecture": "amd64",
		"os":           "linux",
		"config":       map[string]any{},
		"rootfs":       map[string]any{"type": "layers", "diff_ids": []string{diffID}},
	})
	if err != nil {
		return err
	}
	dir := filepath.Join(served, "v2", filepath.FromSlash(name))
	configDesc, err := writeBlob(dir, "application/vnd.oci.image.config.v1+json", config)
	if err != nil {
		return err
	}
	layerDesc, err := writeBlob(dir, "application/vnd.oci.image.layer.v1.tar+gzip", layer)
	if err != nil {
		return err
	}
	manifest, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        configDesc,
		"layers":        []any{layerDesc},
	})
	if err != nil {
		return err
	}
	sum := sha256.Sum256(manifest)
	manifests := filepath.Join(dir, "manifests")
	if err := os.MkdirAll(manifests, 0o750); err != nil {
		return err
	}
	// Under the tag and under the digest, which is what a client asks for once it has pinned one.
	for _, ref := range []string{tag, "sha256:" + hex.EncodeToString(sum[:])} {
		if err := os.WriteFile(filepath.Join(manifests, ref), manifest, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// layerOf returns the tree under src as a gzipped tar and the digest of the tar before
// compression, which is what an image config lists as the layer's diff_id.
func layerOf(src string) ([]byte, string, error) {
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	epoch := time.Unix(0, 0).UTC()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == src {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		name := strings.TrimSuffix(filepath.ToSlash(rel), FixtureSuffix)
		if d.IsDir() {
			return tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: name + "/", Mode: 0o755, ModTime: epoch})
		}
		body, err := os.ReadFile(p) // #nosec G304 G122 -- a file under the scenario's own directory
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		// A built program keeps its execute bit, without which Trivy does not read it as one.
		mode := int64(0o644)
		if info.Mode()&0o100 != 0 {
			mode = 0o755
		}
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: mode, Size: int64(len(body)), ModTime: epoch}); err != nil {
			return err
		}
		_, err = tw.Write(body)
		return err
	})
	if err != nil {
		return nil, "", err
	}
	if err := tw.Close(); err != nil {
		return nil, "", err
	}
	diff := sha256.Sum256(raw.Bytes())
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write(raw.Bytes()); err != nil {
		return nil, "", err
	}
	if err := zw.Close(); err != nil {
		return nil, "", err
	}
	return gz.Bytes(), "sha256:" + hex.EncodeToString(diff[:]), nil
}

// writeBlob writes body under dir/blobs by its digest and returns its descriptor.
func writeBlob(dir, mediaType string, body []byte) (map[string]any, error) {
	sum := sha256.Sum256(body)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	blobs := filepath.Join(dir, "blobs")
	if err := os.MkdirAll(blobs, 0o750); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(blobs, digest), body, 0o600); err != nil {
		return nil, fmt.Errorf("blob %s: %w", digest, err)
	}
	return map[string]any{"mediaType": mediaType, "digest": digest, "size": len(body)}, nil
}
