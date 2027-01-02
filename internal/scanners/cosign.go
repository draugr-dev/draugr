package scanners

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"regexp"
	"strings"

	"github.com/draugr-dev/draugr/internal/netpolicy"
	"github.com/draugr-dev/draugr/internal/toolexec"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// cosignScannerName is the scanner's name in the registry and in a descriptor.
const cosignScannerName = "cosign"

// The exit codes cosign uses to say what went wrong, from its own `cmd/cosign/errors` package.
// Observed against cosign 3.1.3.
//
// Only zero is a pass. The three below are findings, and every other code is an error this
// control reports rather than a result: cosign returns 1 for anything it has no specific code
// for, which includes a registry it could not reach and a transparency log that did not answer.
// Reading 1 as "unsigned" would turn an unreachable registry into a clean bill of health.
// The values config.controls.provenance.unmatched takes, as the control resolves them. Spelled
// here rather than imported: internal/controllers already imports this package's siblings, and a
// scanner reaching back into a controller for three strings would be a cycle waiting to happen.
const (
	unmatchedWarn = "warn"
	unmatchedFail = "fail"
)

// What cosign says about an attestation, which is the form a GitHub artifact attestation takes.
// Observed against cosign 3.1.1.
//
// An attestation gets no exit code of its own: cosign exits 1 and explains. So the outcomes that
// mean something on that path are recognized by the sentence, and anything unrecognized stays an
// error. Wording that moves upstream turns a finding into an error rather than into a pass.
//
// The message carries the identity it found, which is why this path needs no second read. It
// names the field it refused, the identity (`SAN`) or the issuer, and the value is read only from
// a refusal about the field asked for.
const (
	cosignAttestationNoMatch = "no matching attestations"
	cosignIdentityFailed     = "failed to verify certificate identity"
	cosignExpectedSAN        = "expected SAN value"
	cosignExpectedIssuer     = "expected issuer value"
	cosignFound              = `got "`
)

// cosignOnlyAttestations is what `cosign verify` says, from 3.1.6, when a bundle verified under
// the identity asked for and none of the bundles that verified is a cosign signature: an
// attestation, such as a GitHub artifact attestation, whose predicate is SLSA provenance rather
// than cosign's own signing predicate. It is reached only after verification succeeded, because
// a read where nothing verifies fails earlier with `no matching attestations`. Earlier releases
// exited 0 on the same image, and this scanner reads both answers the same way.
const cosignOnlyAttestations = "no matching signatures exist"

// cosignOfflineUnproven is what cosign says under its own --offline about a signature that
// carries no inclusion proof: the only way left to show it is in the transparency log is to ask
// the log. cosign 3.1.6 wraps it as "no matching signatures", which exits 12, the code that
// otherwise means another signer, so it is read by the sentence before the code is.
const cosignOfflineUnproven = "offline verification failed"

// sigstoreTrustRootURL is where cosign fetches Sigstore's trust root when no file is named.
const sigstoreTrustRootURL = "https://tuf-repo-cdn.sigstore.dev"

// offlineRefusal is the error for a check this run cannot make: offline, with no trust root named.
//
// Without a file, cosign fetches Sigstore's trust root from its CDN on every verify, a cached copy
// or not, and a run told to reach only its targets does not reach a third party for it. The
// message names the setting that makes the check possible offline, so the reader keeps the control
// rather than loses it.
func offlineRefusal(expect expectation) error {
	if !netpolicy.Offline() || expect.TrustRoot != "" {
		return nil
	}
	// The setting leads: the console gives a target's reason one line, and the part a reader can
	// act on is the part that has to survive the cut.
	return fmt.Errorf("set config.controls.provenance.trustRoot to a trusted_root.json file to "+
		"check signatures offline; without one cosign would fetch Sigstore's trust root from %s, "+
		"and %s", sigstoreTrustRootURL, netpolicy.Because())
}

// unprovenOffline reports a signature cosign could not prove offline as not checked.
//
// It is never a finding. The image is signed, and whether by the declared signer is exactly what
// went unasked, so reading it as unsigned or as somebody else's would report a check nobody made.
func unprovenOffline(ref string, stderr []byte) error {
	if !strings.Contains(string(stderr), cosignOfflineUnproven) {
		return nil
	}
	return fmt.Errorf("not checked offline: no inclusion proof, so only the Sigstore transparency "+
		"log can confirm the signature on %s; scan online to check it", ref)
}

// onlyAttestationsVerified reports whether cosign verified the image's attestation under the
// identity asked for and refused only because it is not a cosign signature.
func onlyAttestationsVerified(code int, stderr []byte) bool {
	return code == 1 && strings.Contains(string(stderr), cosignOnlyAttestations)
}

const (
	cosignExitNoSignature   = 10
	cosignExitNonExistent   = 11
	cosignExitNoMatch       = 12
	cosignExitNoCertificate = 13
)

// cosignConfigSchema is the JSON Schema for the job config this scanner receives.
//
// Every key in it is written by the control, not by a descriptor. They are declared because the
// engine holds a job's config to its scanner's schema, and they are refused under
// `controls.provenance.cosign` by the control's own validation, because a key that a descriptor
// can write and that has no effect is worse than one it cannot write at all.
//
// It matters more here than it would elsewhere. `identityRegexp: ".*"` accepts a signature from
// anybody, so a scanner block that could set it would be a way to turn the control green without
// touching the signer it appears to be governed by. Plan writes all six on every job, so whatever
// reached the block is overwritten before it is read.
const cosignConfigSchema = `{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "signer": {
      "type": "string",
      "readOnly": true,
      "description": "Set by the control: the name of the signer covering this image."
    },
    "issuer": {
      "type": "string",
      "readOnly": true,
      "description": "Set by the control: the OIDC issuer the signature must carry."
    },
    "identity": {
      "type": "string",
      "readOnly": true,
      "description": "Set by the control: the exact signing identity to require."
    },
    "identityRegexp": {
      "type": "string",
      "readOnly": true,
      "description": "Set by the control: the pattern the signing identity must match."
    },
    "unmatched": {
      "type": "string",
      "readOnly": true,
      "description": "Set by the control: what an image no signer covers is worth."
    },
    "trustRoot": {
      "type": "string",
      "readOnly": true,
      "description": "Set by the control: a Sigstore trusted-root file to verify against."
    },
    "declared": {
      "type": "array",
      "items": {"type": "string"},
      "readOnly": true,
      "description": "Set by the control: the names of every signer this image's component is judged by, whether or not one covers it."
    }
  }
}`

// cosignVerifier checks that a container image carries a Sigstore signature from the identity the
// descriptor expects. It serves the "provenance" control.
//
// The strict check runs first and the verdict is cosign's, never a comparison of Draugr's. Reading
// back a signature with a permissive identity pattern and then matching the subject in Go would
// put the whole guarantee behind one string comparison, and a pattern loose enough to match
// anything is the documented way this mechanism gets bypassed. So Draugr decides *what* to expect,
// passes it to cosign, and believes the exit code.
//
// The permissive read happens only after a failure, to say who did sign. It never produces a pass.
type cosignVerifier struct {
	info plugin.ScannerInfo
	// run executes cosign and returns stdout, stderr and the process exit code. Injected so tests
	// need neither the binary nor a registry.
	//
	// stderr as well as the code, because cosign answers about a signature with an exit code and
	// about an attestation with a sentence. Reading only the code loses half the outcomes.
	run func(ctx context.Context, argv []string) (stdout, stderr []byte, code int, err error)
}

// NewCosign returns the Sigstore verification scanner.
func NewCosign() plugin.Scanner {
	return &cosignVerifier{
		info: plugin.ScannerInfo{
			Name:         cosignScannerName,
			Binary:       "cosign",
			Origin:       "sigstore",
			Controls:     []string{"provenance"},
			TargetKinds:  []plugin.TargetKind{plugin.TargetImage},
			ConfigSchema: json.RawMessage(cosignConfigSchema),
			Data: []plugin.DataSource{{
				Name:  "Sigstore trust root",
				Hosts: []string{"tuf-repo-cdn.sigstore.dev"},
				Local: "--trusted-root <file>, set as config.controls.provenance.trustRoot",
			}},
			// Two effects rather than one, because only the second is a third party: the registry
			// holds the image the descriptor names, and an offline run still reaches it.
			Effects: []plugin.Effect{{
				Kind:   plugin.EffectDisclosure,
				Detail: "the digest of each image checked, to the registry holding it",
			}, {
				Kind: plugin.EffectDisclosure,
				Detail: "where a signature carries no inclusion proof, the signature, its certificate " +
					"and a hash of what it signed, to the Sigstore transparency log",
				Online: true,
			}},
		},
		run: runCosign,
	}
}

// Info identifies the scanner.
func (s *cosignVerifier) Info() plugin.ScannerInfo { return s.info }

// Prewarm fetches the Sigstore trust root once, into the cache cosign keeps under ~/.sigstore.
//
// Without it every job fetches it, so a component with fourteen images opens fourteen concurrent
// requests for one file. A failure here is not fatal: the root is fetched again by the first job
// that needs it, and a run that cannot reach it fails there with a message about the image it was
// checking rather than about a warm nobody asked for.
func (s *cosignVerifier) Prewarm(ctx context.Context) error {
	if _, _, _, err := s.run(ctx, []string{"cosign", "initialize"}); err != nil {
		return fmt.Errorf("cosign: fetching the Sigstore trust root: %w", err)
	}
	return nil
}

// ReadsLocalData says a job verifies against the descriptor's own trust root, so the public one need
// not be fetched (implements plugin.LocalDataReader).
func (s *cosignVerifier) ReadsLocalData(cfg plugin.Config) bool {
	return expectationFrom(cfg).TrustRoot != ""
}

// TrustRootOf is the Sigstore trust root file a job verifies against, and "" for a job that names
// none.
func TrustRootOf(job plugin.ScanJob) string {
	if job.Scanner != cosignScannerName {
		return ""
	}
	return expectationFrom(job.Config).TrustRoot
}

// trustRootMediaType begins the mediaType of every version of a Sigstore trusted-root file.
const trustRootMediaType = "application/vnd.dev.sigstore.trustedroot"

// CheckTrustRoot says why path cannot be used as a trust root, naming the setting and the file.
//
// Checked before cosign runs, because cosign reports a missing file as "no such file or directory"
// and nothing else, which printed beside an image reads as the image missing.
func CheckTrustRoot(path string) error {
	raw, err := os.ReadFile(path) // #nosec G304 -- the file the descriptor names
	if err != nil {
		reason := err
		if pe, ok := errors.AsType[*fs.PathError](err); ok {
			reason = pe.Err
		}
		// In brackets rather than after a colon, because the console gives a reason from its last colon.
		return fmt.Errorf("the provenance control's trustRoot, %s, cannot be read (%w); a relative path is "+
			"read from the directory draugr runs in", path, reason)
	}
	var root struct {
		MediaType string `json:"mediaType"`
	}
	if err := json.Unmarshal(raw, &root); err != nil || !strings.HasPrefix(root.MediaType, trustRootMediaType) {
		return fmt.Errorf("the provenance control's trustRoot, %s, is not a Sigstore trusted-root file; copy "+
			"trusted_root.json from ~/.sigstore on a machine that ran `cosign initialize`", path)
	}
	return nil
}

// DataState reports the Sigstore trust root's version and when this machine last fetched it
// (implements plugin.DataStater).
func (s *cosignVerifier) DataState(ctx context.Context) []plugin.DataState {
	return cosignTrustRoot(ctx)
}

// Scan verifies one image against the expectation the control resolved for it.
func (s *cosignVerifier) Scan(ctx context.Context, target plugin.Target, cfg plugin.Config) (sarif.Report, error) {
	img, ok := target.(plugin.ImageTarget)
	if !ok {
		return sarif.Report{}, fmt.Errorf("cosign: expected an image target, got %s", target.Kind())
	}
	ref, byDigest := cosignRef(img)
	if ref == "" {
		return sarif.Report{}, errors.New("cosign: the image has neither a reference nor a digest")
	}

	expect := expectationFrom(cfg)
	if err := offlineRefusal(expect); err != nil {
		return sarif.Report{}, err
	}
	if expect.TrustRoot != "" {
		if err := CheckTrustRoot(expect.TrustRoot); err != nil {
			return sarif.Report{}, err
		}
	}
	result, observed, err := s.check(ctx, ref, expect)
	if err != nil {
		return sarif.Report{}, err
	}
	report := sarif.Report{Tool: cosignScannerName}
	report.Provenance = []sarif.Provenance{{
		Tool:   cosignScannerName,
		Fields: append(cosignFields(expect, byDigest, img.Ref, observed), declaredField(cfg)),
	}}
	if result != nil {
		result.Location = sarif.Location{URI: img.Ref}
		report.Results = []sarif.Result{*result}
	}
	return report, nil
}

// expectation is what this image is supposed to carry, as the control resolved it. A zero value
// means nothing was declared, which is the discovery case.
type expectation struct {
	Signer   string
	Issuer   string
	Identity string
	Regexp   string
	// Unmatched is what an image no signer covers is worth, when nothing was declared.
	Unmatched string
	TrustRoot string
}

// declared reports whether the descriptor said who should have signed this.
func (e expectation) declared() bool { return e.Issuer != "" && (e.Identity != "" || e.Regexp != "") }

// expectationFrom reads the control's resolved expectation out of the job config.
func expectationFrom(cfg plugin.Config) expectation {
	str := func(key string) string {
		v, _ := cfg[key].(string)
		return v
	}
	return expectation{
		Signer:    str("signer"),
		Issuer:    str("issuer"),
		Identity:  str("identity"),
		Regexp:    str("identityRegexp"),
		Unmatched: str("unmatched"),
		TrustRoot: str("trustRoot"),
	}
}

// check runs the verification and turns its outcome into at most one finding, plus what was
// observed about the signature either way.
func (s *cosignVerifier) check(ctx context.Context, ref string, expect expectation) (*sarif.Result, string, error) {
	if !expect.declared() {
		return s.observe(ctx, ref, expect)
	}
	_, stderr, code, err := s.run(ctx, cosignArgs(ref, expect, false))
	if err := unprovenOffline(ref, stderr); err != nil {
		return nil, "", err
	}
	// An attestation rather than a signature: cosign exits 1 and names the identity it found in
	// the same breath, so there is nothing to read back. This is the shape a GitHub artifact
	// attestation takes, which makes it the common path rather than the exotic one.
	if code == 1 && attestationIdentityFailed(string(stderr)) {
		found := sanFrom(string(stderr))
		message := fmt.Sprintf("Signed by %s, not %s.", withoutHost(found), expect.Signer)
		// cosign checks the identity first, so a refusal naming only an issuer is about a signature
		// carrying the declared identity.
		if issuer := issuerFrom(string(stderr)); found == "" && issuer != "" {
			message = wrongIssuer(issuer, expect)
		}
		return &sarif.Result{
			Tool:     cosignScannerName,
			RuleID:   "provenance-unexpected-identity",
			Level:    sarif.LevelError,
			Score:    9.0,
			HasScore: true,
			Message:  message,
		}, "", nil
	}
	// The declared signer's attestation verified, and cosign refused it only for not being a
	// cosign signature. The same image passed with exit 0 before cosign 3.1.6.
	if onlyAttestationsVerified(code, stderr) {
		return nil, "", nil
	}
	// A signature in the bundle format that does not verify: one made with a key and no
	// transparency-log entry, as an organization signing offline makes, or one whose log entry
	// names another certificate. cosign answers both with exit 1 and a sentence rather than a code
	// of its own. The registry holds a signature and it is not the declared signer's, which is the
	// same finding as a signature with no certificate; any other exit 1 still stops the control.
	if signedButUnverified(code, stderr) {
		return &sarif.Result{
			Tool:     cosignScannerName,
			RuleID:   "provenance-unexpected-identity",
			Level:    sarif.LevelError,
			Score:    9.0,
			HasScore: true,
			Message:  fmt.Sprintf("Signed by %s, not %s.", withoutHost(""), expect.Signer),
		}, "", nil
	}
	switch code {
	case 0:
		return nil, "", nil
	case cosignExitNoMatch, cosignExitNoCertificate:
		// Signed by somebody. Who, comes from a second read rather than from parsing what the
		// first one printed, and it leads the message: a Fulcio identity is around ninety-five
		// characters and the console gives a finding ninety-six, so whatever comes first is what
		// a reader gets. The whole of it travels in the report document.
		observed, _, _, _ := s.identityOf(ctx, ref, expect)
		// What was found leads, what was expected closes. Both have to survive a console
		// message budget of ninety-six characters, and the identity is seventy of them.
		message := fmt.Sprintf("Signed by %s, not %s.", describeObserved(observed), expect.Signer)
		if got := observed.Optional; got.Issuer != "" && got.Issuer != expect.Issuer && expect.names(got.Subject) {
			message = wrongIssuer(got.Issuer, expect)
		}
		return &sarif.Result{
			Tool:     cosignScannerName,
			RuleID:   "provenance-unexpected-identity",
			Level:    sarif.LevelError,
			Score:    9.0,
			HasScore: true,
			Message:  message,
		}, "", nil
	case cosignExitNoSignature, cosignExitNonExistent:
		return &sarif.Result{
			Tool:     cosignScannerName,
			RuleID:   "provenance-unsigned",
			Level:    sarif.LevelError,
			Score:    7.0,
			HasScore: true,
			Message: fmt.Sprintf("Expected %s and found no signature in the registry. Nothing "+
				"connects this image to the build that produced it.", expect.Signer),
		}, "", nil
	}
	return nil, "", fmt.Errorf("cosign: verifying %s: %w", ref, err)
}

// names reports whether a signature's identity is the one the signer declares, or matches its
// pattern as cosign matches it.
func (e expectation) names(subject string) bool {
	if e.Identity != "" {
		return subject == e.Identity
	}
	matched, err := regexp.MatchString(e.Regexp, subject)
	return e.Regexp != "" && err == nil && matched
}

// wrongIssuer is the message of a signature that carries the declared identity from another issuer.
// It gives the two issuers rather than the identity, which is the one the signer declares and would
// read as the signer refusing itself. Without their scheme, for the console's ninety-six characters.
func wrongIssuer(found string, expect expectation) string {
	host := func(issuer string) string { return strings.TrimPrefix(issuer, "https://") }
	return fmt.Sprintf("Signer %s, wrong issuer: %s, not %s.", expect.Signer, host(found), host(expect.Issuer))
}

// Signature is who a registry says signed an image.
//
// Unsigned and unreadable are separate answers. An image nobody signed is the ordinary case for
// anything published by somebody else, and an image signed by an identity that could not be read
// is a signature the reader should go and look at.
type Signature struct {
	Identity string // the Fulcio SAN, empty where a signature is present and its identity is not
	Issuer   string // the OIDC issuer that vouched for it
	Signed   bool   // whether the registry holds a signature at all
}

// WhoSigned reports the Sigstore signature on an image, for a caller proposing who should be
// trusted to sign it.
//
// The same read the control performs when a descriptor has declared no signer, exported so that
// discovery and verification ask the registry the same question. Written twice they would answer
// differently on the case that matters: an attestation carries its identity in the certificate
// rather than the payload, so the naive read succeeds with an empty answer and the images most
// likely to have provenance are the ones discovery would say nothing about.
// trustRoot is the descriptor's own Sigstore root where it set one, and empty for the public
// root. A discovery that skipped it would report nothing for exactly the organizations that run
// their own Sigstore, which are the ones whose signers are least guessable.
func WhoSigned(ctx context.Context, ref, trustRoot string) (Signature, error) {
	return (&cosignVerifier{run: runCosign}).whoSigned(ctx, ref, expectation{TrustRoot: trustRoot})
}

func (s *cosignVerifier) whoSigned(ctx context.Context, ref string, expect expectation) (Signature, error) {
	if err := offlineRefusal(expect); err != nil {
		return Signature{}, err
	}
	sig, code, stderr, err := s.identityOf(ctx, ref, expect)
	if err := unprovenOffline(ref, stderr); err != nil {
		return Signature{}, err
	}
	switch {
	case code == 0 && err != nil:
		// cosign verified something and printed what this could not read. Not an absence of
		// identity: an answer nobody read, which is an error rather than an empty signer.
		return Signature{}, err
	case code == 0 && sig.Optional.Subject == "" && sig.Critical.Type != cosignSignatureType,
		onlyAttestationsVerified(code, stderr):
		// An attestation verified under the permissive read, printed with no identity in it
		// before cosign 3.1.6 and refused for not being a signature from it. Either way its
		// signer is read from the probes.
		subject, issuer := s.attestedBy(ctx, ref, expect)
		return Signature{Identity: subject, Issuer: issuer, Signed: true}, nil
	case code == 0:
		return Signature{Identity: sig.Optional.Subject, Issuer: sig.Optional.Issuer, Signed: true}, nil
	case code == cosignExitNoSignature, code == cosignExitNonExistent:
		return Signature{}, nil
	case code == cosignExitNoMatch, code == cosignExitNoCertificate, signedButUnverified(code, stderr):
		// Signed, and no signature on it verifies as a Sigstore keyless one, so there is no
		// certificate identity to read. A signature made with a key carries no certificate at all,
		// and one that fails verification carries nothing that can be believed. Either way the
		// registry holds a signature, which is a different fact about the image from holding none,
		// and the read that asked has answered rather than failed.
		return Signature{Signed: true}, nil
	}
	return Signature{}, fmt.Errorf("cosign: reading the signature on %s: %w", ref, err)
}

// signedButUnverified reports whether cosign refused a read because the signatures it found in the
// Sigstore bundle format do not verify, as distinct from every other reason it exits 1.
//
// cosign verifies each bundle the registry holds and, when none verifies, joins their failures under
// one sentence. That sentence is only reached once bundles were found and fetched: a registry or a
// trust root that could not be reached fails before it, with a message of its own, and stays an
// error. Exit 1 with anything else is not read as a signature, because reading an unreachable
// registry as a signed image would describe an image nobody looked at.
func signedButUnverified(code int, stderr []byte) bool {
	return code == 1 && strings.Contains(string(stderr), cosignAttestationNoMatch)
}

// observe reads back whoever signed the image, for a descriptor that has not said who should
// have. Under the default `unmatched: observe` it is never a pass and never a failure on its own:
// it reports what is there so somebody can decide, which is the step before a policy exists.
//
// Under `warn` or `fail` the absence of a signer is the finding, whatever the registry holds. A
// signature from an identity nobody declared establishes only that somebody signed, and anybody
// can: accepting it would let a descriptor that requires coverage pass an image signed by whoever
// pushed it.
func (s *cosignVerifier) observe(ctx context.Context, ref string, expect expectation) (*sarif.Result, string, error) {
	sig, err := s.whoSigned(ctx, ref, expect)
	if err != nil {
		return nil, "", err
	}
	observed, message := unsignedNote(ref),
		"No signer covers this image and it carries no signature in the registry."
	if sig.Signed {
		// Recorded either way, where the control accounts for the run: the identity found is the
		// answer to what a signer for this image would declare.
		observed = observedIdentity(ref, sig.Identity, sig.Issuer)
		message = fmt.Sprintf("No signer covers this image, which is signed by %s.", withoutHost(sig.Identity))
	}
	if expect.Unmatched != unmatchedWarn && expect.Unmatched != unmatchedFail {
		// No finding. An image somebody else signed, or nobody did, that this descriptor has not
		// claimed is not something to fix, and a note per image is how an inventory of fourteen
		// becomes fourteen rows nobody reads.
		return nil, observed, nil
	}
	level, score := sarif.LevelWarning, 4.0
	if expect.Unmatched == unmatchedFail {
		level, score = sarif.LevelError, 7.0
	}
	return &sarif.Result{
		Tool:     cosignScannerName,
		RuleID:   "provenance-not-covered",
		Level:    level,
		Score:    score,
		HasScore: true,
		Message:  message,
	}, observed, nil
}

// The two shapes an observation takes, so the control can tell them apart when it aggregates.
const (
	unsignedMark = "\tunsigned"
)

// attestedBy asks cosign what an attestation or bundle signature is signed by, and who issued that
// identity, by refusing values it cannot carry and reading the ones it names instead. Each half is
// empty when it could not be read.
//
// Two refusals, because cosign checks the identity before the issuer and stops at the first that
// differs. The first names an impossible identity, and the refusal says which identity is there.
// The second names that identity and an impossible issuer, and the refusal says which issuer is
// there. The issuer is never assumed: the same identity from a different issuer is a different
// signer, and a signer written with the wrong one fails the image it was read from.
func (s *cosignVerifier) attestedBy(ctx context.Context, ref string, expect expectation) (subject, issuer string) {
	probe := expect
	probe.Identity, probe.Regexp, probe.Issuer = impossibleIdentity, "", impossibleIssuer
	_, stderr, _, _ := s.run(ctx, cosignArgs(ref, probe, false))
	subject = sanFrom(string(stderr))
	if subject == "" {
		return "", ""
	}
	probe.Identity = subject
	_, stderr, _, _ = s.run(ctx, cosignArgs(ref, probe, false))
	return subject, issuerFrom(string(stderr))
}

// observedIdentity records one image and who signed it. An unreadable identity is still recorded,
// because an image that carries something is a different fact from one that carries nothing.
func observedIdentity(ref, subject, issuer string) string {
	if subject == "" {
		return ref + "\tsigned, identity not reported\t"
	}
	return ref + "\t" + subject + "\t" + issuer
}

// unsignedNote records that an image carries no signature at all.
func unsignedNote(ref string) string { return ref + unsignedMark }

// signature is the part of cosign's JSON this scanner reads.
type signature struct {
	Critical struct {
		// Type is "cosign container image signature" for a signature, and the predicate URI for
		// an attestation. Which decides whether the identity is in the payload at all.
		Type string `json:"type"`
	} `json:"critical"`
	Optional struct {
		Issuer  string `json:"Issuer"`
		Subject string `json:"Subject"`
	} `json:"optional"`
}

// cosignSignatureType is what cosign calls its own signature. Anything else in that field is a
// predicate URI, which means the artifact carries an attestation rather than a bare signature.
const cosignSignatureType = "cosign container image signature"

// impossibleIdentity is a value no Fulcio certificate can carry, used to ask cosign what an
// attestation *is* signed by.
//
// An attestation's identity is not in the payload cosign prints: a permissive read of one
// succeeds with an empty `optional` block, so discovery would report nothing about the images
// most likely to have provenance. Refusing a specific identity is the one channel cosign offers,
// and its refusal names what it found instead. A space cannot appear in a SAN URI, so nothing
// real collides with it, and a message that stops reporting the identity leaves discovery saying
// so rather than saying something wrong.
const impossibleIdentity = "draugr asked what this is signed by"

// impossibleIssuer does for the issuer what impossibleIdentity does for the identity. An issuer is
// a URL, which cannot contain a space either.
const impossibleIssuer = "draugr asked who issued this"

// identityOf reads back who signed, with an identity pattern that matches anything.
//
// The pattern is why this is a separate method with a name that says what it does. cosign refuses
// a keyless verification with no identity at all, so reading one back means asking for any, and a
// call that accepts any signature must never be mistaken for a call that checked one.
//
// What cosign said on stderr comes back with the code, because a bundle signature that does not
// verify is answered with a sentence and exit 1 rather than with a code of its own.
func (s *cosignVerifier) identityOf(ctx context.Context, ref string, expect expectation) (signature, int, []byte, error) {
	out, stderr, code, err := s.run(ctx, cosignArgs(ref, expect, true))
	if code != 0 {
		return signature{}, code, stderr, err
	}
	var sigs []signature
	if err := json.Unmarshal(out, &sigs); err != nil || len(sigs) == 0 {
		return signature{}, code, stderr, fmt.Errorf("cosign: reading the signature on %s: %w", ref, err)
	}
	return sigs[0], 0, stderr, nil
}

// attestationIdentityFailed reports whether cosign refused an attestation because the identity on
// it was not the expected one, as distinct from every other reason it exits 1.
func attestationIdentityFailed(said string) bool {
	return strings.Contains(said, cosignAttestationNoMatch) &&
		strings.Contains(said, cosignIdentityFailed)
}

// sanFrom pulls the identity cosign found out of the sentence it refused with. An empty result
// leaves the finding saying the identity could not be read, which is true and better than a guess.
//
// Only from a refusal about the identity. cosign refuses an issuer in a sentence of the same shape,
// and taking the value it found there would put an issuer where the identity belongs.
func sanFrom(said string) string { return foundIn(said, cosignExpectedSAN) }

// issuerFrom pulls the issuer cosign found out of the sentence it refused with, empty when the
// refusal was about something else.
func issuerFrom(said string) string { return foundIn(said, cosignExpectedIssuer) }

// foundIn reads the value cosign says it found in the first refusal about the named field:
// `expected <field> value "<x>", got "<found>"`, or `… value to match regex "<x>", got "<found>"`.
// cosign joins one refusal per signature it tried, one per line, so the field is matched per line
// and a refusal about another field never supplies the value.
func foundIn(said, field string) string {
	for _, line := range strings.Split(said, "\n") {
		_, rest, ok := strings.Cut(line, field)
		if !ok {
			continue
		}
		_, rest, ok = strings.Cut(rest, cosignFound)
		if !ok {
			continue
		}
		if got, _, ok := strings.Cut(rest, `"`); ok {
			return got
		}
	}
	return ""
}

// cosignArgs builds the command. `readBack` swaps the declared identity for a pattern that
// matches anything, which is how an unknown signer is read and never how one is verified.
func cosignArgs(ref string, expect expectation, readBack bool) []string {
	argv := []string{"cosign", "verify", "--output", "json"}
	switch {
	case readBack:
		argv = append(argv, "--certificate-identity-regexp", ".*", "--certificate-oidc-issuer-regexp", ".*")
	case expect.Identity != "":
		argv = append(argv, "--certificate-identity", expect.Identity,
			"--certificate-oidc-issuer", expect.Issuer)
	default:
		argv = append(argv, "--certificate-identity-regexp", expect.Regexp,
			"--certificate-oidc-issuer", expect.Issuer)
	}
	if expect.TrustRoot != "" {
		argv = append(argv, "--trusted-root", expect.TrustRoot)
	}
	// cosign's own --offline stops it asking the transparency log about a signature with no
	// inclusion proof, which the trusted root alone does not: cosign 3.1.6 sets up its log client
	// before it reads the root. It is deprecated there, and test/integration holds that the pinned
	// cosign still takes it. offlineRefusal has already refused a run with no root, which this
	// flag alone would leave fetching one.
	if netpolicy.Offline() {
		argv = append(argv, "--offline")
	}
	// --insecure-ignore-tlog is never passed. Without the log there is nothing to say the
	// certificate was valid when it signed rather than valid now, and a short-lived certificate
	// is the whole design.
	return append(argv, ref)
}

// cosignRef prefers the digest, and reports which it used.
//
// A tag can be repointed after the check, so verifying one says less than verifying a digest. It
// still says a great deal more than not looking, and refusing would withhold the control from the
// descriptors most likely to carry an unexpected signer. What it cannot do is go unsaid, which is
// what the second result is for.
func cosignRef(img plugin.ImageTarget) (string, bool) {
	if img.Digest != "" {
		repo, _, _ := strings.Cut(img.Ref, "@")
		repo, _, _ = cutTag(repo)
		if repo == "" {
			return "", false
		}
		return repo + "@" + img.Digest, true
	}
	// An image: that carries the digest itself is verified at that digest, as one with a separate
	// digest: is, and is pinned the same.
	return img.Ref, strings.Contains(img.Ref, "@")
}

// cutTag removes a trailing `:tag`, leaving a registry port alone.
func cutTag(ref string) (string, string, bool) {
	slash := strings.LastIndex(ref, "/")
	colon := strings.LastIndex(ref, ":")
	if colon > slash {
		return ref[:colon], ref[colon+1:], true
	}
	return ref, "", false
}

// cosignFields records what this job was measured against: who was expected, and whether the
// image was named in a way that pins it.
func cosignFields(expect expectation, byDigest bool, ref, observed string) []sarif.Field {
	who := "no signer declared"
	if expect.declared() {
		who = expect.Signer
	}
	pinned := "tag"
	if byDigest {
		pinned = "digest"
	}
	fields := []sarif.Field{{Key: "signer", Value: who}, {Key: "pinned", Value: pinned}}
	if observed != "" {
		fields = append(fields, sarif.Field{Key: "observed", Value: observed})
	}
	_ = ref
	return fields
}

// declaredField hands back the names of the signers this image's component is judged by, so the
// control can tell a descriptor with no signers from one whose signers match none of its images.
// Each job carries them because the control aggregates from what its jobs report and nothing else.
//
// The names arrive as a Go slice from the plan and as a JSON array from a stored config, and leave
// as a JSON array, because a signer's name may hold any character a separator could.
func declaredField(cfg plugin.Config) sarif.Field {
	names := []string{}
	switch v := cfg["declared"].(type) {
	case []string:
		names = v
	case []any:
		for _, n := range v {
			if s, ok := n.(string); ok {
				names = append(names, s)
			}
		}
	}
	encoded, _ := json.Marshal(names) // #nosec G104 -- a []string always marshals
	return sarif.Field{Key: "declared", Value: string(encoded)}
}

// describeObserved names who actually signed, or says that could not be read.
//
// Without its scheme and host, because the console gives a finding's message ninety-six
// characters and a Fulcio identity spends the first nineteen on `https://github.com/` before it
// says anything that distinguishes one signer from another. What is left, the repository, the
// workflow and the ref, is the part a reader is trying to compare against what they expected, and
// it fits. The identity in full is in the control's account of the run and in the report document.
func describeObserved(sig signature) string {
	return withoutHost(sig.Optional.Subject)
}

// withoutHost drops a leading scheme and host from an identity URI, and leaves anything that is
// not one alone: an email address and a SPIFFE ID are both valid Fulcio subjects.
func withoutHost(subject string) string {
	if subject == "" {
		return "a workload whose identity could not be read"
	}
	rest, ok := strings.CutPrefix(subject, "https://")
	if !ok {
		return subject
	}
	_, path, ok := strings.Cut(rest, "/")
	if !ok {
		return subject
	}
	return path
}

// runCosign executes cosign and separates the exit code from a failure to run it at all.
func runCosign(ctx context.Context, argv []string) ([]byte, []byte, int, error) {
	out, err := toolexec.Run(ctx, "", argv)
	if err == nil {
		return out, nil, 0, nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		// exit.Stderr rather than the wrapped message: the message is one shortened line, and the
		// identity cosign found sits at the end of a long one.
		return out, exit.Stderr, exit.ExitCode(), err
	}
	// Not a failed verification: cosign could not be started. Code -1 falls through every case
	// that means something, so the caller reports it rather than reading it as a result.
	return out, nil, -1, err
}
