package tools

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/draugr-dev/draugr/internal/draugrhome"
)

// Provisioning downloads pinned, checksum-verified scanner binaries into a Draugr-managed
// directory. It is deliberately explicit: only `draugr tools install` triggers it, every
// download is verified against a SHA-256 pinned below before it touches disk, and nothing is
// fetched during a scan. Pins come from each upstream's published `*_checksums.txt`.

// semgrepVersion is the pinned Semgrep release.
//
// Semgrep publishes no release binary, its GitHub releases carry no assets at all. So it is
// installed from PyPI into a virtual environment Draugr owns, with every artifact in the resolved
// tree pinned by the digest PyPI publishes. See python.go.
//
// Bumping it means regenerating the pins:
//
//	python3 internal/tools/pythonpins/generate.py semgrep <version>
const semgrepVersion = "1.188.0"

// Download/extract size caps guard against a malicious or corrupt server (decompression
// bombs, endless bodies). Scanner archives are tens of MB; 512 MiB is comfortably above that.
const (
	maxDownloadBytes = 512 << 20
	maxBinaryBytes   = 512 << 20
)

// Asset is one platform's download for an installable tool. When BinaryInArchive is empty the
// downloaded file is the binary itself (a bare release binary, e.g. cosign), not an archive.
type Asset struct {
	URL string
	// URLTemplate renders the download URL for a version other than the pinned one, with
	// {version} substituted (no leading "v"). Empty means Draugr cannot fetch another version of
	// this platform's build, and will say so rather than guessing at a URL shape.
	URLTemplate     string
	SHA256          string
	BinaryInArchive string // name of the binary within the .tar.gz; "" = the download is the binary
	// DataInArchive is a directory prefix inside the archive to extract alongside the binary,
	// e.g. "cfg/" for kube-bench's benchmark definitions.
	//
	// Some tools are not one file. kube-bench without its cfg/ tree exits complaining about a
	// missing "target_mapping" section, which names an internal structure rather than the 276 files
	// nobody copied, so installing the binary alone is a half-install that looks whole.
	DataInArchive string
}

// CosignSpec describes how to verify a tool release's provenance with cosign, for upstreams
// that publish a keyless signature over their checksums file. It is optional and additive:
// the SHA-256 pin remains the mandatory integrity floor; cosign proves the checksums file was
// signed by the upstream's expected release identity. Verification uses the cosign CLI (no Go
// sigstore dependency) and the new Sigstore bundle format.
type CosignSpec struct {
	// ChecksumsURL is the upstream's signed checksums file, listing each asset's SHA-256.
	ChecksumsURL string
	// ChecksumsURLTemplate and BundleURLTemplate render those URLs for another version.
	ChecksumsURLTemplate string
	BundleURLTemplate    string
	// BundleURL is the Sigstore bundle (.sigstore.json) signing ChecksumsURL.
	BundleURL string
	// IdentityRegexp is the required signing certificate identity (--certificate-identity-regexp).
	IdentityRegexp string
	// OIDCIssuer is the required OIDC issuer (--certificate-oidc-issuer).
	OIDCIssuer string
}

// InstallSpec pins an installable tool to a version and its per-platform assets, keyed by
// "GOOS/GOARCH" (e.g. "linux/amd64").
type InstallSpec struct {
	Binary  string
	Version string
	// ChecksumsURLTemplate is an *unsigned* checksums file for an arbitrary version, for an
	// upstream that publishes one but signs nothing. Weaker than Cosign and much better than
	// nothing: it catches a corrupted or truncated download.
	ChecksumsURLTemplate string
	Assets               map[string]Asset
	// Cosign, when set, verifies the release's provenance in addition to the SHA-256 pin. Nil for
	// upstreams that publish no signature (e.g. gitleaks). Those stay SHA-256-only.
	Cosign *CosignSpec
	// DataDir is where Asset.DataInArchive is written, relative to Draugr's own directory.
	// Namespaced by tool so a second tool with data files does not collide with the first.
	DataDir string
}

// installable is the pinned manifest.
//
// Every SHA-256 here is the hash of the bytes at the URL beside it, taken by downloading them.
// Where the upstream also publishes a checksums file it is read and compared, because a checksums
// file is a claim and the bytes are the fact. `scripts/update-tool-pins.py` does both and refuses
// to write a manifest where they disagree, which is also what keeps a version bump from being a
// hand-copied column of hex.
var installable = map[string]InstallSpec{
	"trivy": {
		Binary:  "trivy",
		Version: "0.77.0",
		// Trivy signs its checksums file with keyless cosign (new Sigstore bundle format).
		Cosign: &CosignSpec{
			ChecksumsURL:         "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_checksums.txt",
			ChecksumsURLTemplate: "https://github.com/aquasecurity/trivy/releases/download/v{version}/trivy_{version}_checksums.txt",
			BundleURL:            "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_checksums.txt.sigstore.json",
			BundleURLTemplate:    "https://github.com/aquasecurity/trivy/releases/download/v{version}/trivy_{version}_checksums.txt.sigstore.json",
			IdentityRegexp:       `^https://github\.com/aquasecurity/trivy/\.github/workflows/.*@refs/tags/v.*$`,
			OIDCIssuer:           "https://token.actions.githubusercontent.com",
		},
		Assets: map[string]Asset{
			"linux/amd64": {
				URL:             "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz",
				URLTemplate:     "https://github.com/aquasecurity/trivy/releases/download/v{version}/trivy_{version}_Linux-64bit.tar.gz",
				SHA256:          "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6",
				BinaryInArchive: "trivy",
			},
			"linux/arm64": {
				URL:             "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-ARM64.tar.gz",
				URLTemplate:     "https://github.com/aquasecurity/trivy/releases/download/v{version}/trivy_{version}_Linux-ARM64.tar.gz",
				SHA256:          "fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595",
				BinaryInArchive: "trivy",
			},
			"darwin/amd64": {
				URL:             "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_macOS-64bit.tar.gz",
				URLTemplate:     "https://github.com/aquasecurity/trivy/releases/download/v{version}/trivy_{version}_macOS-64bit.tar.gz",
				SHA256:          "80418b41b3371b2013a28d438f6051e0d430ba6619a71efb4bcb423b367fdfd7",
				BinaryInArchive: "trivy",
			},
			"darwin/arm64": {
				URL:             "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_macOS-ARM64.tar.gz",
				URLTemplate:     "https://github.com/aquasecurity/trivy/releases/download/v{version}/trivy_{version}_macOS-ARM64.tar.gz",
				SHA256:          "83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5",
				BinaryInArchive: "trivy",
			},
		},
	},
	"cosign": {
		Binary:  "cosign",
		Version: "3.1.6",
		// cosign ships bare release binaries (no archive), so BinaryInArchive is empty. It is the tool
		// Draugr uses to verify other tools, so it is pinned by SHA-256 (the mandatory floor), using
		// cosign to verify itself would be circular.
		Assets: map[string]Asset{
			"linux/amd64": {
				URL:         "https://github.com/sigstore/cosign/releases/download/v3.1.6/cosign-linux-amd64",
				URLTemplate: "https://github.com/sigstore/cosign/releases/download/v{version}/cosign-linux-amd64",
				SHA256:      "318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6",
			},
			"linux/arm64": {
				URL:         "https://github.com/sigstore/cosign/releases/download/v3.1.6/cosign-linux-arm64",
				URLTemplate: "https://github.com/sigstore/cosign/releases/download/v{version}/cosign-linux-arm64",
				SHA256:      "bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334",
			},
			"darwin/amd64": {
				URL:         "https://github.com/sigstore/cosign/releases/download/v3.1.6/cosign-darwin-amd64",
				URLTemplate: "https://github.com/sigstore/cosign/releases/download/v{version}/cosign-darwin-amd64",
				SHA256:      "a91eebd5824c1d40a2f3fb730a65f470ec0acf99e5c63dc7b79c322eeb9b5549",
			},
			"darwin/arm64": {
				URL:         "https://github.com/sigstore/cosign/releases/download/v3.1.6/cosign-darwin-arm64",
				URLTemplate: "https://github.com/sigstore/cosign/releases/download/v{version}/cosign-darwin-arm64",
				SHA256:      "0ce6045c42e9f21427b3a8b70d54b130ca35cdd88a38358cc303fc6fec7366ba",
			},
		},
	},
	// notation verifies Notary Project signatures, which is the X.509 half of the provenance
	// control: a certificate chaining to a trust store the descriptor names, rather than a
	// short-lived Sigstore identity. Azure Pipelines signs this way, and so does anybody with
	// their own PKI.
	//
	// SHA-256 only. notation publishes a checksums file and cosign signatures over its release
	// assets, and the floor is what every tool here is held to.
	"notation": {
		Binary:  "notation",
		Version: "1.3.2",
		Assets: map[string]Asset{
			"linux/amd64": {
				URL:             "https://github.com/notaryproject/notation/releases/download/v1.3.2/notation_1.3.2_linux_amd64.tar.gz",
				URLTemplate:     "https://github.com/notaryproject/notation/releases/download/v{version}/notation_{version}_linux_amd64.tar.gz",
				SHA256:          "e1a0f060308086bf8020b2d31defb7c5348f133ca0dba6a1a7820ef3cbb6dfe5",
				BinaryInArchive: "notation",
			},
			"linux/arm64": {
				URL:             "https://github.com/notaryproject/notation/releases/download/v1.3.2/notation_1.3.2_linux_arm64.tar.gz",
				URLTemplate:     "https://github.com/notaryproject/notation/releases/download/v{version}/notation_{version}_linux_arm64.tar.gz",
				SHA256:          "34143c7b816a50104824278080a5cf12bbf855488e003f62e6acf27ed25c423c",
				BinaryInArchive: "notation",
			},
			"darwin/amd64": {
				URL:             "https://github.com/notaryproject/notation/releases/download/v1.3.2/notation_1.3.2_darwin_amd64.tar.gz",
				URLTemplate:     "https://github.com/notaryproject/notation/releases/download/v{version}/notation_{version}_darwin_amd64.tar.gz",
				SHA256:          "72fade2ccb0765e2ff26b53c9ca663dd33dc4f2020b2b8493e703a9ccf6174a2",
				BinaryInArchive: "notation",
			},
			"darwin/arm64": {
				URL:             "https://github.com/notaryproject/notation/releases/download/v1.3.2/notation_1.3.2_darwin_arm64.tar.gz",
				URLTemplate:     "https://github.com/notaryproject/notation/releases/download/v{version}/notation_{version}_darwin_arm64.tar.gz",
				SHA256:          "054bf6e9fb2619390dab9c74e5d6c511bde7609f3a060ee512c6aead2440c214",
				BinaryInArchive: "notation",
			},
		},
	},
	// kube-bench is the alternative infrastructure scanner: the native reader is the default, and
	// this exists for anyone who wants the upstream tool's own answers. Its release carries the
	// binary and a 276-file cfg/ tree of benchmark definitions, installing one without the other
	// produces a tool that cannot run.
	//
	// SHA-256 only: kube-bench publishes a checksums file and no signature over it.
	"kube-bench": {
		Binary:  "kube-bench",
		Version: "0.17.0",
		DataDir: "kube-bench",
		Assets: map[string]Asset{
			"linux/amd64": {
				URL:             "https://github.com/aquasecurity/kube-bench/releases/download/v0.17.0/kube-bench_0.17.0_linux_amd64.tar.gz",
				URLTemplate:     "https://github.com/aquasecurity/kube-bench/releases/download/v{version}/kube-bench_{version}_linux_amd64.tar.gz",
				SHA256:          "6cdba6e4a191beca209270b4ff8d4f49405a865532b648f29c3b97ab110567ff",
				BinaryInArchive: "kube-bench",
				DataInArchive:   "cfg/",
			},
			"linux/arm64": {
				URL:             "https://github.com/aquasecurity/kube-bench/releases/download/v0.17.0/kube-bench_0.17.0_linux_arm64.tar.gz",
				URLTemplate:     "https://github.com/aquasecurity/kube-bench/releases/download/v{version}/kube-bench_{version}_linux_arm64.tar.gz",
				SHA256:          "e711180a24be81e69dc6f18ca3f8ebeac2614b78696ffe26887d923b66a232c0",
				BinaryInArchive: "kube-bench",
				DataInArchive:   "cfg/",
			},
		},
	},

	"gosec": {
		Binary:  "gosec",
		Version: "2.30.0",
		// gosec signs with a key-based (not keyless) cosign bundle, which the identity-based
		// CosignSpec doesn't cover, SHA-256 pin only for now.
		Assets: map[string]Asset{
			"linux/amd64": {
				URL:             "https://github.com/securego/gosec/releases/download/v2.30.0/gosec_2.30.0_linux_amd64.tar.gz",
				URLTemplate:     "https://github.com/securego/gosec/releases/download/v{version}/gosec_{version}_linux_amd64.tar.gz",
				SHA256:          "3fcce2c4e802ff4169217874602a7df355e9a37bcb6ffaa34b08f3d5f336cdfb",
				BinaryInArchive: "gosec",
			},
			"linux/arm64": {
				URL:             "https://github.com/securego/gosec/releases/download/v2.30.0/gosec_2.30.0_linux_arm64.tar.gz",
				URLTemplate:     "https://github.com/securego/gosec/releases/download/v{version}/gosec_{version}_linux_arm64.tar.gz",
				SHA256:          "0867994920453070a5d6a713e35921a3058473e5c3bf777fdd5a2d6f95313fda",
				BinaryInArchive: "gosec",
			},
			"darwin/amd64": {
				URL:             "https://github.com/securego/gosec/releases/download/v2.30.0/gosec_2.30.0_darwin_amd64.tar.gz",
				URLTemplate:     "https://github.com/securego/gosec/releases/download/v{version}/gosec_{version}_darwin_amd64.tar.gz",
				SHA256:          "1b10b496954791f4b57448722f0cb93c0fa4aba24e9d286c0459dfde593e0898",
				BinaryInArchive: "gosec",
			},
			"darwin/arm64": {
				URL:             "https://github.com/securego/gosec/releases/download/v2.30.0/gosec_2.30.0_darwin_arm64.tar.gz",
				URLTemplate:     "https://github.com/securego/gosec/releases/download/v{version}/gosec_{version}_darwin_arm64.tar.gz",
				SHA256:          "cac8c480673fc179798402b6d86efc12b6bcf11c18bcf377fda02cc55846dd97",
				BinaryInArchive: "gosec",
			},
		},
	},
	"gitleaks": {
		Binary:  "gitleaks",
		Version: "8.30.1",
		Assets: map[string]Asset{
			"linux/amd64": {
				URL:             "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz",
				URLTemplate:     "https://github.com/gitleaks/gitleaks/releases/download/v{version}/gitleaks_{version}_linux_x64.tar.gz",
				SHA256:          "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
				BinaryInArchive: "gitleaks",
			},
			"linux/arm64": {
				URL:             "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_arm64.tar.gz",
				URLTemplate:     "https://github.com/gitleaks/gitleaks/releases/download/v{version}/gitleaks_{version}_linux_arm64.tar.gz",
				SHA256:          "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
				BinaryInArchive: "gitleaks",
			},
			"darwin/amd64": {
				URL:             "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_darwin_x64.tar.gz",
				URLTemplate:     "https://github.com/gitleaks/gitleaks/releases/download/v{version}/gitleaks_{version}_darwin_x64.tar.gz",
				SHA256:          "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709",
				BinaryInArchive: "gitleaks",
			},
			"darwin/arm64": {
				URL:             "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_darwin_arm64.tar.gz",
				URLTemplate:     "https://github.com/gitleaks/gitleaks/releases/download/v{version}/gitleaks_{version}_darwin_arm64.tar.gz",
				SHA256:          "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5",
				BinaryInArchive: "gitleaks",
			},
		},
	},
	"syft": {
		Binary:  "syft",
		Version: "1.57.2",
		// SHA-256 only, though Syft does sign. It publishes the older cosign cert+signature pair
		// (checksums.txt.pem / .sig) rather than a Sigstore bundle, and CosignSpec models the bundle
		// format, so install-time verification cannot be expressed here yet.
		//
		// The values below were still checked before being copied: cosign verify-blob against
		// syft_1.49.0_checksums.txt with the anchore/syft identity returned "Verified OK", so
		// these hashes come from a file provably signed by Syft's release workflow.
		Assets: map[string]Asset{
			"linux/amd64": {
				URL:             "https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_linux_amd64.tar.gz",
				URLTemplate:     "https://github.com/anchore/syft/releases/download/v{version}/syft_{version}_linux_amd64.tar.gz",
				SHA256:          "ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b",
				BinaryInArchive: "syft",
			},
			"linux/arm64": {
				URL:             "https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_linux_arm64.tar.gz",
				URLTemplate:     "https://github.com/anchore/syft/releases/download/v{version}/syft_{version}_linux_arm64.tar.gz",
				SHA256:          "8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6",
				BinaryInArchive: "syft",
			},
			"darwin/amd64": {
				URL:             "https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_darwin_amd64.tar.gz",
				URLTemplate:     "https://github.com/anchore/syft/releases/download/v{version}/syft_{version}_darwin_amd64.tar.gz",
				SHA256:          "73c6100bc43fbcc1c99aed3428d859c6289c4076be7e296dde7e427324c15908",
				BinaryInArchive: "syft",
			},
			"darwin/arm64": {
				URL:             "https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_darwin_arm64.tar.gz",
				URLTemplate:     "https://github.com/anchore/syft/releases/download/v{version}/syft_{version}_darwin_arm64.tar.gz",
				SHA256:          "38afbcc03a9d9afac2d7572432fd2c435e051e03930582ea90f4710ffb515224",
				BinaryInArchive: "syft",
			},
		},
	},
	"grype": {
		Binary:  "grype",
		Version: "0.122.1",
		// SHA-256 only, for the same reason as Syft above: Anchore publishes the older cosign
		// cert+signature pair (checksums.txt.pem / .sig) rather than a Sigstore bundle, and
		// CosignSpec models the bundle format.
		//
		// The values below were checked before being copied. `cosign verify-blob` against
		// grype_0.117.0_checksums.txt, with the anchore/grype workflow identity and the GitHub Actions
		// OIDC issuer, returned "Verified OK". So these hashes come from a file provably signed by
		// Grype's release workflow.
		//
		// The floor is not arbitrary: the v5 database schema reached end of life on 2026-03-06,
		// and a client older than v0.88.0 goes on scanning happily against a database that stopped
		// being updated. Do not lower it.
		Assets: map[string]Asset{
			"linux/amd64": {
				URL:             "https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_linux_amd64.tar.gz",
				URLTemplate:     "https://github.com/anchore/grype/releases/download/v{version}/grype_{version}_linux_amd64.tar.gz",
				SHA256:          "f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538",
				BinaryInArchive: "grype",
			},
			"linux/arm64": {
				URL:             "https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_linux_arm64.tar.gz",
				URLTemplate:     "https://github.com/anchore/grype/releases/download/v{version}/grype_{version}_linux_arm64.tar.gz",
				SHA256:          "819e5be3d9516432fedb7b6b56df7306c3a16607606dfc05826eefbb00e471da",
				BinaryInArchive: "grype",
			},
			"darwin/amd64": {
				URL:             "https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_darwin_amd64.tar.gz",
				URLTemplate:     "https://github.com/anchore/grype/releases/download/v{version}/grype_{version}_darwin_amd64.tar.gz",
				SHA256:          "8063aef11b52e6da342068aa6980e92f40b28849eff990c8375a0a8e6b6dfbc5",
				BinaryInArchive: "grype",
			},
			"darwin/arm64": {
				URL:             "https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_darwin_arm64.tar.gz",
				URLTemplate:     "https://github.com/anchore/grype/releases/download/v{version}/grype_{version}_darwin_arm64.tar.gz",
				SHA256:          "8bbb3c01695d1e954875cf9f7403c5d3cdb652caf763867955fad520e3cd6c00",
				BinaryInArchive: "grype",
			},
		},
	},
	// OSV-Scanner ships bare release binaries, a SHA256SUMS file listing them and SLSA provenance
	// (multiple.intoto.jsonl), and signs nothing cosign can check, so it is pinned by SHA-256. Each
	// value below is the hash of the downloaded bytes, and each matched osv-scanner_SHA256SUMS of the
	// same release. The checksums file is what checks a version other than the pinned one.
	"osv-scanner": {
		Binary:               "osv-scanner",
		Version:              "2.7.1",
		ChecksumsURLTemplate: "https://github.com/google/osv-scanner/releases/download/v{version}/osv-scanner_SHA256SUMS",
		Assets: map[string]Asset{
			"linux/amd64": {
				URL:         "https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64",
				URLTemplate: "https://github.com/google/osv-scanner/releases/download/v{version}/osv-scanner_linux_amd64",
				SHA256:      "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8",
			},
			"linux/arm64": {
				URL:         "https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_arm64",
				URLTemplate: "https://github.com/google/osv-scanner/releases/download/v{version}/osv-scanner_linux_arm64",
				SHA256:      "983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81",
			},
			"darwin/amd64": {
				URL:         "https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_darwin_amd64",
				URLTemplate: "https://github.com/google/osv-scanner/releases/download/v{version}/osv-scanner_darwin_amd64",
				SHA256:      "b8420d5485ba792626315f1bf9a5a2046e971d38eea75bf9090c38852dbc3b1b",
			},
			"darwin/arm64": {
				URL:         "https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_darwin_arm64",
				URLTemplate: "https://github.com/google/osv-scanner/releases/download/v{version}/osv-scanner_darwin_arm64",
				SHA256:      "b22c02877a811c8f78956e8643efa554932b7378f590d13f8e97d4e9448a29f3",
			},
		},
	},
	"nuclei": {
		Binary:  "nuclei",
		Version: "3.11.1",
		// Nuclei ships .zip archives (extracted by extractFromZip) and publishes no cosign
		// signature, so it is pinned by SHA-256 only.
		Assets: map[string]Asset{
			"linux/amd64": {
				URL:             "https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_linux_amd64.zip",
				URLTemplate:     "https://github.com/projectdiscovery/nuclei/releases/download/v{version}/nuclei_{version}_linux_amd64.zip",
				SHA256:          "ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6",
				BinaryInArchive: "nuclei",
			},
			"linux/arm64": {
				URL:             "https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_linux_arm64.zip",
				URLTemplate:     "https://github.com/projectdiscovery/nuclei/releases/download/v{version}/nuclei_{version}_linux_arm64.zip",
				SHA256:          "8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07",
				BinaryInArchive: "nuclei",
			},
			"darwin/amd64": {
				URL:             "https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_macOS_amd64.zip",
				URLTemplate:     "https://github.com/projectdiscovery/nuclei/releases/download/v{version}/nuclei_{version}_macOS_amd64.zip",
				SHA256:          "75c47ce11e9dbd4288a1c895ed85e3c4df9f4acb8237d6d178da6dccd1628f2a",
				BinaryInArchive: "nuclei",
			},
			"darwin/arm64": {
				URL:             "https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_macOS_arm64.zip",
				URLTemplate:     "https://github.com/projectdiscovery/nuclei/releases/download/v{version}/nuclei_{version}_macOS_arm64.zip",
				SHA256:          "7d7e291addd1fc29a9bf8d089afe878a9799b20229cbea2fb1693fc40fd4c5f0",
				BinaryInArchive: "nuclei",
			},
		},
	},
}

// The checks an install can make, named as the plan's Verify column names them. One vocabulary
// for the plan and the result, so the line printed after an install says the same thing the plan
// said before it, or says why it differs.
const (
	// CheckPinned is a release archive matched against a SHA-256 recorded in this build.
	CheckPinned = "sha256"
	// CheckPinnedSigned is CheckPinned and the upstream's cosign signature over its checksums.
	CheckPinnedSigned = "sha256 + cosign"
	// CheckSigned is another version, listed in checksums the upstream signed with cosign.
	CheckSigned = "upstream cosign"
	// CheckChecksum is another version, listed in an unsigned checksums file the upstream publishes.
	CheckChecksum = "upstream sha256"
	// CheckPyPI is every artifact of a Python package and its dependencies matched against a
	// SHA-256 recorded in this build.
	CheckPyPI = "sha256 (+deps)"
	// CheckNPM is every package in an npm tree matched against a SHA-512 integrity digest in the
	// lockfile recorded in this build.
	CheckNPM = "sha512 (+deps)"
	// CheckGoSumDB is a Go module and every module it builds with, verified against the Go
	// checksum database.
	CheckGoSumDB = "checksum db (+deps)"
	// CheckNone is an install nothing verified.
	CheckNone = "unverified"
)

// Installed describes a successfully provisioned tool.
type Installed struct {
	Name    string
	Version string
	Path    string
	// Verified is the level recorded for this install, the one a scan's attestation reports.
	Verified Level
	// Checked names the check the install passed, one of the Check constants. CheckNone when
	// nothing verified it.
	Checked string
	// SignatureVerified is true when an upstream cosign signature was verified.
	SignatureVerified bool
	// ProvenanceNote says why the install was checked less strongly than the plan expected, such as
	// cosign being absent or the pinned set not applying. Empty when the plan's check was made.
	ProvenanceNote string
	// AlreadyPresent is true when the requested build was already installed and left untouched.
	AlreadyPresent bool
	// Toolchain is the Go release a Go-built tool was built with, as goX.Y.Z. Empty for every other
	// tool.
	Toolchain string
}

// Notes for an install checked less strongly than its plan.
const (
	noteNoCosign         = "cosign not installed, skipped signature check"
	noteNothingPublished = "nothing published to check this version against"
	noteChecksumsFetch   = "could not fetch the upstream checksums"
	noteNoPinsForVersion = "no digests recorded in this build for this version"
	notePythonFallback   = "the hash-pinned set did not install cleanly on this Python or platform, so pip resolved the package without hashes"
	noteNodeFallback     = "npm could not install from the pinned lockfile, so it resolved the package unchecked"
	noteGoFallback       = "the Go checksum database could not be enforced, so the ambient Go settings were used"
)

// cosignLookPath finds the cosign CLI; overridable in tests. A missing cosign is not an error,
// provenance verification degrades to the SHA-256 pin with a note.
var cosignLookPath = func() (string, error) { return exec.LookPath("cosign") }

// runCosignVerify runs `cosign <args>`; overridable in tests.
var runCosignVerify = func(ctx context.Context, cosignPath string, args []string) error {
	cmd := exec.CommandContext(ctx, cosignPath, args...) // #nosec G204 -- cosignPath from LookPath; args are built from the pinned manifest // nosem: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- verifying with the cosign CLI is the point; path from LookPath, args from the pinned manifest
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// Installable returns the names of the tools `tools install` can provision, sorted.
func Installable() []string {
	names := make([]string, 0, len(installable)+len(pythonInstallable)+len(nodeInstallable)+len(goInstallable))
	for name := range installable {
		names = append(names, name)
	}
	// The language-package methods too. A tool missing from here is one `tools install` provisions
	// and every caller believes it cannot, doctor stops offering it, and `tools list` reports it as
	// something the reader has to find themselves.
	for name := range pythonInstallable {
		names = append(names, name)
	}
	for name := range nodeInstallable {
		names = append(names, name)
	}
	for name := range goInstallable {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Spec returns the pinned install spec for a tool.
func Spec(name string) (InstallSpec, bool) {
	s, ok := installable[name]
	return s, ok
}

// SemgrepVersion is the pinned Semgrep version.
func SemgrepVersion() string { return semgrepVersion }

// installPythonTool provisions a tool that ships as a Python package, and reports it the way an
// installed binary is reported.
func installPythonTool(ctx context.Context, name, version, destDir string, spec PythonSpec) (Installed, error) {
	version = managedVersion(name, version)
	root := filepath.Dir(destDir)
	path, level, err := installPython(ctx, root, name, spec, version)
	if err != nil {
		return Installed{}, err
	}
	// LevelPinned when the embedded set applied: every artifact in the resolved tree matched a
	// digest recorded in this binary, which is the same claim a pinned release archive makes and
	// covers more, the dependencies as well as the tool.
	res := Installed{Name: name, Version: version, Path: path, Verified: level, Checked: CheckPyPI}
	if level != LevelPinned {
		res.Checked, res.ProvenanceNote = CheckNone, unpinnedNote(name, version, notePythonFallback)
	}
	return recordManaged(destDir, res)
}

// managedVersion is the version a language-package install fetches: the one asked for without a
// leading "v", or the pinned one when none was.
func managedVersion(name, version string) string {
	if v := strings.TrimPrefix(strings.TrimSpace(version), "v"); v != "" {
		return v
	}
	return ManagedVersion(name)
}

// unpinnedNote says why a language-package install is unverified: the version has no digests
// recorded in this build, or it does and installing from them failed.
func unpinnedNote(name, version, fallback string) string {
	if version != ManagedVersion(name) {
		return noteNoPinsForVersion
	}
	return fallback
}

// recordManaged writes the install record for a language-package tool and returns res.
//
// The shim or binary on PATH is the file the record describes, because it is the file a scan
// executes and the one Current compares on the next run.
func recordManaged(destDir string, res Installed) (Installed, error) {
	sum, err := fileSHA256(res.Path)
	if err != nil {
		return Installed{}, err
	}
	recordInstall(destDir, res.Name, installRecord{
		Version: res.Version, BinarySHA256: sum, Verified: res.Verified, Toolchain: res.Toolchain,
	})
	return res, nil
}

// installNodeTool provisions a tool that ships as an npm package, and reports it the way an
// installed binary is reported.
func installNodeTool(ctx context.Context, name, version, destDir string, spec NodeSpec) (Installed, error) {
	version = managedVersion(name, version)
	root := filepath.Dir(destDir)
	path, level, err := installNode(ctx, root, name, spec, version)
	if err != nil {
		return Installed{}, err
	}
	res := Installed{Name: name, Version: version, Path: path, Verified: level, Checked: CheckNPM}
	if level != LevelPinned {
		res.Checked, res.ProvenanceNote = CheckNone, unpinnedNote(name, version, noteNodeFallback)
	}
	return recordManaged(destDir, res)
}

// installGoTool provisions a tool built with the Go toolchain, and reports it the way an
// installed binary is reported.
func installGoTool(ctx context.Context, name, version, destDir string, spec GoSpec) (Installed, error) {
	version = managedVersion(name, version)
	root := filepath.Dir(destDir)
	built, err := installGo(ctx, root, name, spec, version)
	if err != nil {
		return Installed{}, err
	}
	res := Installed{
		Name: name, Version: version, Path: built.path, Verified: built.level, Checked: CheckGoSumDB,
		Toolchain: built.toolchain,
	}
	switch {
	case built.level != LevelPinned:
		res.Checked, res.ProvenanceNote = CheckNone, noteGoFallback
	case version != ManagedVersion(name):
		// The checksum database answers for any version, so the check is the same one. The level is
		// not: pinned means the version Draugr ships, and the database's signed log is what vouches
		// for this one.
		res.Verified = LevelSigned
	}
	return recordManaged(destDir, res)
}

// pythonVersions pins each Python-packaged tool.
var pythonVersions = map[string]string{"semgrep": semgrepVersion}

// ManagedVersion is the pinned version of a tool provisioned through one of the language-package
// paths, or "" for anything obtained as a release archive or not managed at all.
//
// One place to ask, because the callers that need it, the install plan, `tools list`, the
// up-to-date check, each named the paths individually, and a path added later joined none of
// them.
func ManagedVersion(name string) string {
	for _, v := range []string{pythonVersions[name], nodeVersions[name], goVersions[name]} {
		if v != "" {
			return v
		}
	}
	return ""
}

// PythonVersion is the pinned version of a tool obtained as a Python package.
func PythonVersion(name string) string { return pythonVersions[name] }

// BinDir is Draugr's managed tool directory: bin/ under $DRAUGR_HOME when it is set, and
// ~/.draugr/bin otherwise.
//
// The Python and Node environments sit beside it, under the same directory, because the install
// derives their place from this one.
func BinDir() (string, error) {
	root, err := draugrhome.Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "bin"), nil
}

// DataRoot is where tools that need more than a binary keep it, one directory per tool.
//
// Beside bin/ rather than inside it: a directory of YAML on PATH is confusing, and a tool's data
// has a different lifetime from its binary. Reinstalling one should not silently orphan the other
// somewhere a reader has to guess at.
func DataRoot() (string, error) {
	root, err := draugrhome.Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "data"), nil
}

// DataDirFor returns where a tool's supporting files live, or "" when it has none.
func DataDirFor(name string) string {
	spec, ok := installable[name]
	if !ok || spec.DataDir == "" {
		return ""
	}
	root, err := DataRoot()
	if err != nil {
		return ""
	}
	return filepath.Join(root, spec.DataDir)
}

func platformKey() string { return runtime.GOOS + "/" + runtime.GOARCH }

// PlatformKey is the key into InstallSpec.Assets for the machine Draugr is running on.
func PlatformKey() string { return platformKey() }

// Install downloads the pinned build of name, verifies its SHA-256, extracts the binary, and
// installs it into destDir with an executable bit. client may be nil (a default is used). The
// download is verified before anything is written, and the binary is placed atomically. Install
// provisions a pinned tool into destDir. A tool already present at exactly the pinned build is
// left alone unless force is set. See the install manifest below.
func Install(ctx context.Context, name, destDir string, client *http.Client, force bool) (Installed, error) {
	return InstallVersion(ctx, name, "", destDir, client, force)
}

// InstallVersion installs a specific version, or the pinned one when version is empty.
//
// would hide the order, and the order is the security property.
//
//nolint:gocyclo // one linear sequence: resolve, download, verify, extract, record. Splitting it
func InstallVersion(ctx context.Context, name, version, destDir string, client *http.Client, force bool) (Installed, error) {
	// A tool that ships as a language package is obtained differently and verified the same way.
	// Handled first so the release-archive path below stays one linear sequence. Current first, on
	// the same terms as a release binary: a rebuild of something already in place costs minutes and
	// a network round, and changes nothing.
	if managed(name) && !force {
		if rec, path, ok := currentManaged(destDir, name, version); ok {
			return Installed{
				Name: name, Version: rec.Version, Path: path, Verified: rec.Verified, AlreadyPresent: true,
				Toolchain: rec.Toolchain,
			}, nil
		}
	}
	if pySpec, ok := PythonTool(name); ok {
		return installPythonTool(ctx, name, version, destDir, pySpec)
	}
	if nodeSpec, ok := NodeTool(name); ok {
		return installNodeTool(ctx, name, version, destDir, nodeSpec)
	}
	if goSpec, ok := GoTool(name); ok {
		return installGoTool(ctx, name, version, destDir, goSpec)
	}
	spec, err := SpecFor(name, version)
	if err != nil {
		return Installed{}, err
	}
	asset, ok := spec.Assets[platformKey()]
	if !ok {
		return Installed{}, fmt.Errorf("%s: no pinned build for %s", name, platformKey())
	}
	if !force {
		if dest, ok := alreadyInstalled(destDir, name, spec, asset); ok {
			return Installed{
				Name:           name,
				Version:        spec.Version,
				Path:           dest,
				AlreadyPresent: true,
			}, nil
		}
	}

	if client == nil {
		client = &http.Client{Timeout: 3 * time.Minute}
	}

	data, err := download(ctx, client, asset.URL)
	if err != nil {
		return Installed{}, fmt.Errorf("download %s: %w", name, err)
	}

	sum := sha256.Sum256(data)
	gotSHA := hex.EncodeToString(sum[:])

	// A recorded SHA is the strongest thing available and needs no network. It exists only for
	// the version Draugr ships.
	level, checked, provenanceNote := LevelPinned, CheckPinned, ""
	signatureVerified := false
	if asset.SHA256 != "" {
		if gotSHA != asset.SHA256 {
			return Installed{}, fmt.Errorf("%s: checksum mismatch for %s: got %s, want %s",
				name, asset.URL, gotSHA, asset.SHA256)
		}
		// Optional provenance layer: verify the upstream's cosign signature over the checksums
		// file (where published), before anything is written. The SHA-256 pin above is the
		// mandatory floor; this adds signed-by-the-expected-identity assurance on top.
		if spec.Cosign != nil {
			signatureVerified, provenanceNote, err = verifyCosignProvenance(ctx, client, spec.Cosign, asset.URL, gotSHA)
			if err != nil {
				return Installed{}, fmt.Errorf("%s: provenance verification failed: %w", name, err)
			}
			if signatureVerified {
				level, checked, provenanceNote = LevelSigned, CheckPinnedSigned, ""
			}
		}
	} else {
		level, provenanceNote, err = verifyByPublishedChecksums(ctx, client, spec, asset, gotSHA)
		if err != nil {
			return Installed{}, err
		}
		checked = checkFor(level)
		signatureVerified = level == LevelSigned
	}

	// A bare binary (BinaryInArchive == "") is the downloaded file itself; otherwise extract it
	// from the archive (.tar.gz or .zip, detected by content).
	bin := data
	if asset.BinaryInArchive != "" {
		bin, err = extractBinary(data, asset.BinaryInArchive)
		if err != nil {
			return Installed{}, fmt.Errorf("extract %s: %w", name, err)
		}
	}

	if err := os.MkdirAll(destDir, 0o750); err != nil {
		return Installed{}, err
	}
	dest := filepath.Join(destDir, spec.Binary)
	if err := writeExecutable(dest, bin); err != nil {
		return Installed{}, err
	}
	// The data tree, if this tool is more than a binary. After the binary so a failure here leaves
	// an installed tool that doctor will report as missing its data. Which is true, and better than
	// a rolled-back install that reports nothing at all.
	if asset.DataInArchive != "" && spec.DataDir != "" {
		root, err := DataRoot()
		if err != nil {
			return Installed{}, err
		}
		dataDir := filepath.Join(root, spec.DataDir)
		n, err := extractTree(data, asset.DataInArchive, dataDir)
		if err != nil {
			return Installed{}, fmt.Errorf("extract %s data: %w", name, err)
		}
		slog.Debug("installed tool data", "tool", name, "files", n, "dir", dataDir)
	}

	binSum := sha256.Sum256(bin)
	recordInstall(destDir, name, installRecord{
		Version:      spec.Version,
		AssetSHA256:  gotSHA,
		BinarySHA256: hex.EncodeToString(binSum[:]),
		Verified:     level,
	})
	return Installed{
		Name:              name,
		Version:           spec.Version,
		Path:              dest,
		Verified:          level,
		Checked:           checked,
		SignatureVerified: signatureVerified,
		ProvenanceNote:    provenanceNote,
	}, nil
}

// checkFor names the check a download of another version passed, from the level it earned.
func checkFor(level Level) string {
	switch level {
	case LevelSigned:
		return CheckSigned
	case LevelChecksum:
		return CheckChecksum
	default:
		return CheckNone
	}
}

// verifyCosignProvenance verifies an upstream's cosign signature over its checksums file, then
// confirms the downloaded archive's SHA-256 is listed there. Returns (true, note) on success;
// (false, note) with a nil error when cosign is not installed (graceful degrade to the SHA-256
// floor); an error when cosign is present but verification fails (fail closed).
func verifyCosignProvenance(ctx context.Context, client *http.Client, cs *CosignSpec, assetURL, wantSHA string) (bool, string, error) {
	cosignPath, err := cosignLookPath()
	if err != nil {
		return false, noteNoCosign, nil
	}

	checksums, err := download(ctx, client, cs.ChecksumsURL)
	if err != nil {
		return false, "", fmt.Errorf("download signed checksums: %w", err)
	}
	bundle, err := download(ctx, client, cs.BundleURL)
	if err != nil {
		return false, "", fmt.Errorf("download signature bundle: %w", err)
	}

	dir, err := os.MkdirTemp("", "draugr-cosign-")
	if err != nil {
		return false, "", err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	checksumsPath := filepath.Join(dir, "checksums.txt")
	bundlePath := filepath.Join(dir, "checksums.sigstore.json")
	if err := os.WriteFile(checksumsPath, checksums, 0o600); err != nil {
		return false, "", err
	}
	if err := os.WriteFile(bundlePath, bundle, 0o600); err != nil {
		return false, "", err
	}

	args := []string{
		"verify-blob",
		"--bundle", bundlePath,
		"--certificate-identity-regexp", cs.IdentityRegexp,
		"--certificate-oidc-issuer", cs.OIDCIssuer,
		checksumsPath,
	}
	if err := runCosignVerify(ctx, cosignPath, args); err != nil {
		return false, "", fmt.Errorf("cosign verify-blob: %w", err)
	}

	// The checksums file is now proven authentic; confirm our archive is one of its entries.
	assetFile := path.Base(assetURL)
	if !checksumsContain(checksums, assetFile, wantSHA) {
		return false, "", fmt.Errorf("%s (sha256:%s) is not listed in the signed checksums", assetFile, wantSHA)
	}
	return true, "cosign signature verified", nil
}

// checksumsContain reports whether a "<sha256>  <filename>" checksums file lists file with sha.
func checksumsContain(checksums []byte, file, sha string) bool {
	sc := bufio.NewScanner(bytes.NewReader(checksums))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 2 && fields[1] == file && strings.EqualFold(fields[0], sha) {
			return true
		}
	}
	return false
}

// downloadBackoff is the wait before each retry of a download refused for a reason that may pass:
// three retries over seven seconds. Tests shorten it.
var downloadBackoff = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}

// download fetches url, retrying a refusal that may pass on its own (a server error, a rate
// limit, or a status no RFC defines, which comes from a proxy or limiter between here and the
// upstream). A 403 or 404 says the same thing every time and fails at once.
//
// Only the transfer is retried. Every caller verifies the bytes it gets back once, and a checksum,
// signature or provenance mismatch on a complete body is an error, never a reason to fetch again
// until a file happens to match. Each retry logs one warning, which the default log level shows,
// so an install that pauses says why.
func download(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		data, retry, err := downloadOnce(ctx, client, url)
		if err == nil || !retry || attempt >= len(downloadBackoff) {
			if err != nil && attempt > 0 {
				err = fmt.Errorf("%w (after %d attempts)", err, attempt+1)
			}
			return data, err
		}
		slog.Warn(fmt.Sprintf("download failed, retrying in %s (attempt %d of %d)",
			downloadBackoff[attempt], attempt+2, len(downloadBackoff)+1), "url", url, "reason", err)
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("%w (retry interrupted: %w)", err, ctx.Err())
		case <-time.After(downloadBackoff[attempt]):
		}
	}
}

// downloadOnce makes one request and says whether a failure is worth another.
func downloadOnce(ctx context.Context, client *http.Client, url string) ([]byte, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, false, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, ctx.Err() == nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, mayPass(resp.StatusCode), refusedDownload(resp)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDownloadBytes))
	return data, err != nil && ctx.Err() == nil, err
}

// mayPass reports whether a refusal with this status is worth retrying: a server error, a rate
// limit, or a status no RFC defines. Every other client error describes the request, and repeating
// the request repeats the answer.
func mayPass(code int) bool {
	return code >= 500 || code == http.StatusTooManyRequests || http.StatusText(code) == ""
}

// refusedBodyBytes caps how much of a refusal's body is quoted. A proxy or rate limiter that
// answers with a status of its own usually says why in its first line, or in the title of an
// error page, which refusedPageBytes leaves room to find.
const (
	refusedBodyBytes = 200
	refusedPageBytes = 4096
)

// refusedDownload describes a non-200 answer by who gave it: the host that answered after
// redirects (a release download passes through more than one), the Server and Via headers that
// name a proxy, and the start of the body. A bare status leaves an operator unable to tell an
// upstream outage from a proxy or rate limiter between them and the upstream.
func refusedDownload(resp *http.Response) error {
	host := ""
	if resp.Request != nil && resp.Request.URL != nil {
		host = resp.Request.URL.Host
	}
	msg := fmt.Sprintf("unexpected status %s", resp.Status)
	if host != "" {
		msg += " from " + host
	}
	var via []string
	for _, h := range []string{"Server", "Via"} {
		if v := printable(resp.Header.Get(h)); v != "" {
			via = append(via, strings.ToLower(h)+" "+v)
		}
	}
	if len(via) > 0 {
		msg += " (" + strings.Join(via, ", ") + ")"
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, refusedPageBytes))
	if text := refusalText(body); text != "" {
		msg += ": " + text
	}
	return errors.New(msg)
}

// refusalText is what a refusal's body says, cut short: an error page's title when it has one,
// since an HTML page spends its first bytes on a doctype, and otherwise its first bytes.
func refusalText(body []byte) string {
	lower := bytes.ToLower(body)
	if start := bytes.Index(lower, []byte("<title>")); start >= 0 {
		start += len("<title>")
		if end := bytes.Index(lower[start:], []byte("</title>")); end >= 0 {
			if title := printable(string(body[start : start+end])); title != "" {
				return clip(title)
			}
		}
	}
	return clip(printable(string(body)))
}

// clip cuts s to refusedBodyBytes, at a rune boundary.
func clip(s string) string {
	if len(s) <= refusedBodyBytes {
		return s
	}
	cut := refusedBodyBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// printable keeps a remote answer safe to print in a terminal: control characters, escape
// sequences included, become spaces, and runs of whitespace collapse to one.
func printable(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// zipMagic is the local-file-header signature at the start of every .zip archive ("PK\x03\x04").
var zipMagic = []byte("PK\x03\x04")

// extractBinary pulls the named binary from a downloaded archive, dispatching on the archive's
// magic bytes: .zip archives (Nuclei) start with zipMagic; everything else is treated as .tar.gz
// (Trivy, gitleaks, gosec). Content-based detection avoids depending on the asset's URL suffix,
// which lets tests use bare httptest URLs.
func extractBinary(data []byte, binary string) ([]byte, error) {
	if bytes.HasPrefix(data, zipMagic) {
		return extractFromZip(data, binary)
	}
	return extractFromTarGz(data, binary)
}

// extractFromZip returns the contents of the first file whose base name is binary.
func extractFromZip(data []byte, binary string) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	for _, f := range zr.File {
		if filepath.Base(f.Name) != binary {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		defer func() { _ = rc.Close() }()
		return io.ReadAll(io.LimitReader(rc, maxBinaryBytes))
	}
	return nil, fmt.Errorf("%q not found in archive", binary)
}

// extractFromTarGz returns the contents of the first regular file whose base name is binary.
func extractFromTarGz(data []byte, binary string) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer func() { _ = gz.Close() }()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil, fmt.Errorf("%q not found in archive", binary)
		}
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag != tar.TypeReg || filepath.Base(hdr.Name) != binary {
			continue
		}
		return io.ReadAll(io.LimitReader(tr, maxBinaryBytes))
	}
}

// writeExecutable atomically places data at dest with an executable bit, via a temp file in
// the same directory followed by rename (so a partial write never leaves a broken binary).
func writeExecutable(dest string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".draugr-tool-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op once the rename succeeds

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, dest)
}

// --- install manifest -------------------------------------------------------------------
//
// Re-provisioning is common: CI runs `tools install` on every job. Downloading and verifying a
// tool that is already present at the pinned version is pure waste (a 162 MB re-download for
// trivy), so we record what we installed and skip when it's still intact.
//
// The record holds the *binary's* checksum, not just a version string. The pinned SHA-256 covers
// the upstream archive, so it can't be compared against an extracted binary. But we can compare
// against what we ourselves wrote. That way "already installed" can never quietly accept a binary
// that has been modified since: a mismatch reinstalls.

// manifestName is the record of provisioned tools, kept alongside the binaries.
const manifestName = ".draugr-tools.json"

// installRecord is what we know about a tool we installed into this directory.
type installRecord struct {
	Version      string `json:"version"`
	AssetSHA256  string `json:"assetSha256"`
	BinarySHA256 string `json:"binarySha256"`
	// Verified is how the download was checked. Recorded because install time is the only moment
	// the evidence exists: the checksums file and the signature are not kept, so a later reader
	// asking "how well do we know this binary" has nothing else to go on.
	Verified Level `json:"verified,omitempty"`
	// Toolchain is the Go release a Go-built tool was built with, as goX.Y.Z. Apart from Version,
	// which names the tool's own release, because the two move independently and a reader of either
	// needs the other unchanged.
	Toolchain string `json:"toolchain,omitempty"`
}

func manifestPath(destDir string) string { return filepath.Join(destDir, manifestName) }

func loadManifest(destDir string) map[string]installRecord {
	out := map[string]installRecord{}
	data, err := os.ReadFile(manifestPath(destDir))
	if err != nil {
		return out
	}
	_ = json.Unmarshal(data, &out) // a corrupt manifest just means we reinstall
	return out
}

func recordInstall(destDir, name string, rec installRecord) {
	m := loadManifest(destDir)
	m[name] = rec
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return
	}
	// Best-effort: failing to record costs a redundant download next time, nothing worse.
	_ = os.WriteFile(manifestPath(destDir), data, 0o600)
}

// fileSHA256 hashes a file on disk, streaming so a large binary doesn't land in memory.
func fileSHA256(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- path is ours, under destDir
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// alreadyInstalled reports whether the tool is present at exactly the requested build, unmodified.
//
// The asset digest is compared only where this build records one, which is the version Draugr
// ships. Another version has none to compare, and its record's own digest is the evidence that it
// was installed and not changed since.
func alreadyInstalled(destDir, name string, spec InstallSpec, asset Asset) (string, bool) {
	rec, ok := loadManifest(destDir)[name]
	if !ok || rec.Version != spec.Version || (asset.SHA256 != "" && rec.AssetSHA256 != asset.SHA256) {
		return "", false
	}
	dest := filepath.Join(destDir, spec.Binary)
	got, err := fileSHA256(dest)
	if err != nil || got != rec.BinarySHA256 {
		return "", false
	}
	// A binary whose data is missing cannot run. kube-bench without its cfg/ tree is the case, and
	// calling it current would skip the install that restores the tree.
	if asset.DataInArchive != "" && spec.DataDir != "" {
		root, err := DataRoot()
		if err != nil {
			return "", false
		}
		if _, err := os.Stat(filepath.Join(root, spec.DataDir)); err != nil {
			return "", false
		}
	}
	return dest, true
}

// managed reports whether a tool is obtained as a language package rather than a release archive.
func managed(name string) bool { return ManagedVersion(name) != "" }

// currentManaged reports whether a language-package tool is installed at the requested version
// and unchanged since, with its record and the path on PATH.
//
// The file compared is the one on PATH, the shim or the built binary, because it is the one the
// record describes. The entry point a shim runs is checked as well: a shim whose environment was
// removed matches its record and runs nothing. A Go-built tool is also held to the toolchain it is
// built with, so a build from an older Go is replaced when the pin moves past it.
func currentManaged(destDir, name, version string) (installRecord, string, bool) {
	rec, ok := loadManifest(destDir)[name]
	if !ok || rec.Version != managedVersion(name, version) || rec.BinarySHA256 == "" ||
		!toolchainCurrent(name, rec.Toolchain) {
		return installRecord{}, "", false
	}
	root := filepath.Dir(destDir)
	path := filepath.Join(root, "bin", name)
	got, err := fileSHA256(path)
	if err != nil || got != rec.BinarySHA256 {
		return installRecord{}, "", false
	}
	var entry string
	_, python := PythonTool(name)
	if python {
		entry = filepath.Join(pythonEnvDir(root, name), "bin", name)
	}
	if spec, ok := NodeTool(name); ok {
		entry = filepath.Join(nodeEnvDir(root, name), "node_modules", ".bin", spec.Command)
	}
	if entry != "" {
		if _, err := os.Stat(entry); err != nil {
			return installRecord{}, "", false
		}
	}
	// A virtual environment holds a link to the interpreter that built it, which can need what only
	// the installing job had.
	if python && !startsAlone(path, name) {
		return installRecord{}, "", false
	}
	return rec, path, true
}

// Current reports whether a tool is installed in destDir at the version an install of version
// would fetch, unchanged since Draugr wrote it, and returns that version. An empty version means
// the one Draugr ships.
//
// It is the test InstallVersion applies before leaving a tool alone, so a plan built from it and
// the install that follows agree about what is current. A copy on PATH that Draugr did not install
// is not current by this test, whatever version it reports, because nothing recorded what it is.
func Current(destDir, name, version string) (string, bool) {
	if managed(name) {
		rec, _, ok := currentManaged(destDir, name, version)
		return rec.Version, ok
	}
	spec, err := SpecFor(name, version)
	if err != nil {
		return "", false
	}
	asset, ok := spec.Assets[platformKey()]
	if !ok {
		return "", false
	}
	if _, ok := alreadyInstalled(destDir, name, spec, asset); !ok {
		return "", false
	}
	return spec.Version, true
}

// PlannedVersion is the version an install of version would fetch, and false when Draugr cannot
// install that tool at that version on this platform. An empty version means the one Draugr ships.
func PlannedVersion(name, version string) (string, bool) {
	if managed(name) {
		return managedVersion(name, version), true
	}
	spec, err := SpecFor(name, version)
	if err != nil {
		return "", false
	}
	if _, ok := spec.Assets[platformKey()]; !ok {
		return "", false
	}
	return spec.Version, true
}

// PlannedCheck names the check an install of version will make, before it runs, in the words the
// install's result uses. Empty when Draugr cannot install the tool.
func PlannedCheck(name, version string) string {
	if managed(name) {
		if _, ok := GoTool(name); ok {
			// The checksum database answers for every version of a module.
			return CheckGoSumDB
		}
		if managedVersion(name, version) != ManagedVersion(name) {
			return CheckNone
		}
		if _, ok := NodeTool(name); ok {
			return CheckNPM
		}
		return CheckPyPI
	}
	spec, err := SpecFor(name, version)
	if err != nil {
		return ""
	}
	_, cosignErr := cosignLookPath()
	return releaseCheck(spec, cosignErr == nil)
}

// releaseCheck is the check a release-archive install of spec makes, given whether the cosign CLI
// is available to verify a signature.
//
// A recorded SHA-256 exists only for the version Draugr ships; any other version is checked against
// what the upstream publishes, which for some tools is nothing. Without cosign no signature is
// checked, and the plan says so rather than promising one.
func releaseCheck(spec InstallSpec, cosign bool) string {
	if a, ok := spec.Assets[platformKey()]; ok && a.SHA256 != "" {
		if spec.Cosign != nil && cosign {
			return CheckPinnedSigned
		}
		return CheckPinned
	}
	switch {
	case spec.Cosign != nil && cosign:
		return CheckSigned
	case spec.ChecksumsURLTemplate != "", spec.Cosign != nil:
		return CheckChecksum
	default:
		return CheckNone
	}
}

// extractTree writes every file under prefix in a .tar.gz to dest, preserving the layout below
// prefix, and returns how many it wrote.
//
// The directory is cleared first: a stale file from an older release left beside new ones is a
// benchmark definition nobody chose, and kube-bench would happily read it.
func extractTree(data []byte, prefix, dest string) (int, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return 0, err
	}
	defer func() { _ = gz.Close() }()

	if err := os.RemoveAll(dest); err != nil {
		return 0, err
	}
	if err := os.MkdirAll(dest, 0o750); err != nil {
		return 0, err
	}

	written := 0
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return written, err
		}
		if hdr.Typeflag != tar.TypeReg || !strings.HasPrefix(hdr.Name, prefix) {
			continue
		}
		rel := strings.TrimPrefix(hdr.Name, prefix)
		// Refuse rather than sanitize. Joining a cleaned path would neutralize `..` and write the file
		// somewhere harmless, which is safe and quiet. And quiet is wrong here. An archive is untrusted
		// input even when its checksum matched: the pin proves it is the file upstream published, not
		// that the file is well-behaved, and a traversal attempt in a signed release is something
		// someone needs to hear about rather than have tidied away.
		if rel == "" || filepath.IsAbs(rel) || slices.Contains(strings.Split(rel, "/"), "..") {
			return written, fmt.Errorf("archive entry %q is not a safe relative path", hdr.Name)
		}
		target := filepath.Join(dest, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return written, err
		}
		body, err := io.ReadAll(io.LimitReader(tr, maxBinaryBytes))
		if err != nil {
			return written, err
		}
		if err := os.WriteFile(target, body, 0o600); err != nil {
			return written, err
		}
		written++
	}
	if written == 0 {
		return 0, fmt.Errorf("no files under %q in the archive", prefix)
	}
	return written, nil
}

// verifyByPublishedChecksums checks a download Draugr has no recorded hash for, and reports how
// strongly it managed to, with a note when that is less than the spec allows.
//
// It never refuses for want of evidence, a version somebody asked for is installed even when
// nothing is published to check it against, because refusing would block an operator who knows
// something Draugr does not. It does refuse a **mismatch**: a published checksum that disagrees
// is not missing information, it is information saying the download is wrong, and installing past
// it would be ignoring evidence rather than lacking it.
func verifyByPublishedChecksums(ctx context.Context, client *http.Client, spec InstallSpec, asset Asset, gotSHA string) (Level, string, error) {
	file := assetFileName(asset.URL)

	note := ""
	if spec.Cosign != nil {
		ok, _, err := verifyCosignProvenance(ctx, client, spec.Cosign, asset.URL, gotSHA)
		switch {
		case err != nil:
			// The signature or the checksums say something is wrong. That is evidence, not a gap.
			return "", "", fmt.Errorf("%s %s: %w", spec.Binary, spec.Version, err)
		case ok:
			return LevelSigned, "", nil
		}
		// cosign is not installed, so the signature could not be checked. Fall through to the
		// checksums file on its own rather than treating an absent verifier as a failure.
		note = noteNoCosign
	}

	url := spec.ChecksumsURLTemplate
	if url == "" && spec.Cosign != nil {
		url = spec.Cosign.ChecksumsURL
	}
	if url == "" {
		return LevelUnverified, noteNothingPublished, nil
	}
	checksums, err := download(ctx, client, url)
	if err != nil {
		// Could not fetch them. Unknown, not wrong.
		return LevelUnverified, noteChecksumsFetch, nil
	}
	if !checksumsContain(checksums, file, gotSHA) {
		return "", "", fmt.Errorf("%s %s: %s is not listed with checksum %s in %s, the download does "+
			"not match what the upstream published", spec.Binary, spec.Version, file, gotSHA, url)
	}
	return LevelChecksum, note, nil
}

// assetFileName is the last path segment of a download URL, which is how a checksums file names
// its entries.
func assetFileName(url string) string {
	if i := strings.LastIndex(url, "/"); i >= 0 {
		return url[i+1:]
	}
	return url
}
