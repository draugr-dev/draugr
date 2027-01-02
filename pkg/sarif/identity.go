package sarif

import "strings"

// StableKey is one line-insensitive identity for a finding, for a reader that pairs two scans by a
// single value and cannot try several in turn, as `draugr diff` does. It is the steadiest of these
// keys that the finding has: the package at its version, then the text around the line, then the
// objects failing a check, and its message only where it has none of those or where the text is no
// guide to it (see lineSaysNothing).
//
// The package comes first here, where `draugr diff` tries it later, because a neighbor's upgrade
// changes the lines around a dependency, and a single value has no later pass to fall back on.
//
// Two findings can share a key, as two installs of one package do, so a reader that shows equal
// values as one finding has to number them.
func StableKey(r Result) string {
	if k := PackageKey(r); k != "" {
		return k
	}
	if k := ContentKey(r); k != "" && !lineSaysNothing(r) {
		return k
	}
	if k := ObjectSetKey(r); k != "" {
		return k
	}
	return Identity(r)
}

// lineSaysNothing reports whether the text around r's line may have nothing to do with r: an
// infrastructure-as-code check on the first line of a file. That is where Trivy puts a check about
// the whole file, such as a Dockerfile with no USER, and nothing in its report tells one from a
// check about the line. Keyed on the text there, a new base image would show the missing USER as
// fixed and new.
//
// Only that control. A secret on the first line is about the line, as in a private key's file, and a
// key replaced by another one is a new finding that the text alone tells apart.
func lineSaysNothing(r Result) bool {
	return r.Control == "iac" && r.Location.StartLine == 1
}

// ContentKey is a finding's content fingerprint with its tool and subject, or empty where the
// finding has no fingerprint.
//
// **The message is the weak part of the identity, and some scanners put the commit in it.**
// Gitleaks describes a secret with context that changes between two scans of the same unchanged
// file, so the finding hashes differently on either side and is reported as new *and* fixed at
// once. A diff that invents a finding and retires it in the same breath is one a reviewer learns
// to scroll past, which costs more than the case it was built for.
//
// So a content fingerprint, where the finding has one, is tried first. Draugr computes it from the
// lines around the finding rather than taking a scanner's word for it, so it means the same thing
// whichever tool reported it.
//
// Identity is still tried after it, because matching on either can only find more pairs than
// matching on one. A fingerprint that differs, which is what happens when the lines around a
// finding were edited, would otherwise make it new and fixed for the opposite reason.
func ContentKey(r Result) string {
	hash := r.PartialFingerprints[LineHashKey]
	if hash == "" {
		return ""
	}
	// The tool and the subject stay in the key. A content hash identifies a place in a file, and
	// two scanners finding different things there are two findings.
	return strings.Join([]string{
		"content", r.Tool, r.RuleID, r.Location.URI, hash, r.Component,
		RepositoryIdentity(r.Repository),
	}, "\x00")
}

// PackageKey is a finding about an installed package, keyed by the advisory and the package at its
// version without the message, or empty for a finding that names no package.
//
// Such a finding's message is the vulnerability feed's prose: the advisory's description, the
// version that fixes it, and whether it has an exploit score yet. The feed rewrites all three
// without the package changing, and an image finding has no line to fingerprint, so keyed on
// identity alone the same package in the same image would be reported fixed under the old wording
// and new under the current one, failing a gate on a change that touched nothing. The package at
// its version is what the finding is about: upgrading it changes the key, and the old finding is
// fixed.
func PackageKey(r Result) string {
	if r.Package == nil || r.Package.Name == "" {
		return ""
	}
	return strings.Join([]string{
		"package", r.Tool, r.RuleID, r.Location.URI, r.Package.Name, r.Package.Version, r.Component,
		RepositoryIdentity(r.Repository),
	}, "\x00")
}

// ObjectSetKey is a finding that lists the objects failing one check, keyed by the check and where
// it was read without the message, or empty for a finding that lists none.
//
// Such a finding's message is its list of objects, so one pod joining a check's list changes the
// message of a check that still fails for every object it failed for before. Keyed on identity
// alone, the check would be reported fixed under its old message and new under its current one,
// telling a reviewer a change fixed what it did not.
//
// The objects themselves decide what the pair is: Compare reports a check that gained one as new,
// and one that kept or lost some as unchanged.
func ObjectSetKey(r Result) string {
	if len(r.Objects) == 0 {
		return ""
	}
	return strings.Join([]string{
		"objects", r.Tool, r.RuleID, r.Location.URI, r.Component,
		RepositoryIdentity(r.Repository),
	}, "\x00")
}

// Identity is a stable, line-insensitive key for cross-scan comparison. It deliberately
// excludes the start line (line numbers drift as code moves, which would otherwise report an
// unchanged finding as fixed+new) and the severity level (a re-scored finding is still the same
// underlying issue). For CVE findings (SCA/images) the ruleID is the CVE and the URI is the
// package/image, so this is stable; for SAST it keys on rule + file + message.
//
// It names a kind of finding in a place, not one finding: a file can hold several findings with
// the same identity, and `draugr diff` pairs them one to one rather than as one.
func Identity(r Result) string {
	// Component and repository are included for the opposite reason line and level are not: they do
	// not drift, they are the subject. The same flaw at the same line in two components is two
	// findings carrying two classifications, so one can be P1 and the other P4; the same file in two
	// repositories is two projects to fix. Keyed without them, a diff keeps whichever it saw first
	// and reports the other as neither new nor fixed. It simply is not there.
	//
	// The repository by its identity rather than as written, so a baseline from a scan that spelled
	// it `…/api.git` and a head that spelled it `…/api` agree about which findings they share.
	parts := []string{
		r.Tool, r.RuleID, r.Location.URI, r.Message, r.Component,
		RepositoryIdentity(r.Repository),
	}
	// An imported file can place one advisory in two packages at one line under one message, and the
	// package is then what makes them two findings, as it does for the fingerprint. Only there, so
	// every other finding pairs as it did.
	if pkg := r.ImportedPackage(); pkg != "" {
		parts = append(parts, pkg)
	}
	return strings.Join(parts, "\x00")
}
