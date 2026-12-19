#!/usr/bin/env bash
# Local quality gate, mirrors CI so failures are caught before pushing.
# Runs formatting, vet, lint, race tests + coverage, and vulnerability scan.
set -euo pipefail

cd "$(dirname "$0")/.."

# tool finds a Go tool on PATH or where `go install` puts it, which is often not on PATH. A tool
# found in neither is skipped, and the last line names every check skipped, so a run missing the
# linter cannot end on the same line as a run that linted.
skipped=()
tool() {
	command -v "$1" 2>/dev/null && return
	local bin
	bin="$(go env GOBIN)"
	[ -n "$bin" ] || bin="$(go env GOPATH)/bin"
	[ -x "$bin/$1" ] && echo "$bin/$1"
}

echo "▶ gofmt"
unformatted="$(./scripts/gofiles.sh | xargs gofmt -l)"
if [ -n "$unformatted" ]; then
	echo "  not gofmt-formatted:"
	echo "$unformatted"
	exit 1
fi

echo "▶ go mod tidy"
# CI fails the build when go.mod and go.sum are not what `go mod tidy` would write, and the
# usual way to get there is importing a package that was previously an indirect dependency,
# which builds and tests perfectly well right up until the pipeline says otherwise. Checked
# here so the gate covers what CI covers.
tidy_before=$(cat go.mod go.sum)
go mod tidy
if [ "$tidy_before" != "$(cat go.mod go.sum)" ]; then
	echo "  go.mod/go.sum were not tidy, updated in place. Review and commit:" >&2
	git --no-pager diff --stat -- go.mod go.sum >&2
	exit 1
fi

echo "▶ go vet"
# Twice, because the tag set decides which files exist. Without the second pass an integration
# test that does not compile passes the gate untouched, and the first thing to notice is a CI job
# most pull requests never run. Keep the tag list here and in .golangci.yml together.
go vet ./...
go vet -tags integration ./...

echo "▶ golangci-lint"
# Always use a fresh cache: the persistent golangci-lint cache can report false
# passes locally that then fail in CI (e.g. staticcheck SA4000/QF1001).
if lint="$(tool golangci-lint)"; then
	GOLANGCI_LINT_CACHE="$(mktemp -d)" "$lint" run ./...
else
	echo "  golangci-lint not installed, skipping (CI still enforces it)"
	skipped+=(golangci-lint)
fi

echo "▶ go test (race + coverage)"
go test -race -covermode=atomic -coverprofile=coverage.out ./...

echo "▶ self-scan (sast)"
# Draugr on Draugr, before pushing. Scoped to `sast` because that is the control that reads the
# code you just changed, sca and licenses answer questions about go.mod, which CI can have.
#
# --working-tree, and it is the whole point: without it the scan reads the committed revision and
# says nothing about what you are about to commit, which is the one thing a pre-push check is for.
#
# Semgrep is the reason this earns its four seconds. gosec is already covered by golangci-lint
# above, faster and with no extra install; semgrep is covered nowhere else, so a finding it
# raises is currently first seen in CI.
#
# Skipped rather than fatal when the pieces are missing, and it says which piece: this is the one
# check here that needs tools beyond the Go toolchain, and a contributor should not have to
# install Semgrep to run the tests. A skip still joins the last line's list, as the linter's does,
# so a gate that scanned nothing does not end on the line of one that did.
# bin/draugr, never one on PATH. A gate is a claim about the code in front of you, and an
# installed Draugr is whatever release somebody last downloaded, the one on this machine is nine
# versions behind and does not have the flag below. Checking HEAD with an old binary would answer
# a question nobody asked.
#
# A scanner counts where Draugr finds it: on PATH, or in ~/.draugr/bin, where `draugr tools install`
# puts it and which need not be on PATH.
#
# --no-publish because a pre-push check reports to the person running it and nowhere else. The
# descriptor's `github` publisher turns on inside GitHub Actions, so a workflow that runs this gate
# would otherwise upload a sast-only SARIF to code scanning for its branch, or fail for want of a
# token it never needed.
#
# Both of the descriptor's sast scanners, not either. The scan fails its control when one is
# missing, so a machine holding only Semgrep would fail the gate on "gosec not installed" rather
# than skip, and the skip below names exactly what to install.
has_sast_tool() { command -v "$1" >/dev/null 2>&1 || [ -x "$HOME/.draugr/bin/$1" ]; }
if [ -x bin/draugr ]; then
	missing=()
	for tool in semgrep gosec; do
		has_sast_tool "$tool" || missing+=("$tool")
	done
	if [ ${#missing[@]} -eq 0 ]; then
		bin/draugr scan .draugr/self.saga.yaml --controls sast --working-tree --no-tips --no-publish
	else
		echo "  ${missing[*]} not installed, skipping (bin/draugr tools install ${missing[*]})"
		skipped+=(self-scan)
	fi
else
	echo "  bin/draugr not built, skipping (run: make build)"
	skipped+=(self-scan)
fi

echo "▶ no-conflict-markers"
./scripts/check-no-conflict-markers.sh

echo "▶ gosec-suppressions"
./scripts/check-gosec-suppressions.sh

echo "▶ doc-anchors"
./scripts/check-doc-anchors.py

echo "▶ docs-vocabulary"
./scripts/check-docs-vocabulary.py

echo "▶ public-scope"
./scripts/check-public-scope.sh

echo "▶ slop"
# The throat-clearing openers that announce a point instead of making it. Narrow deliberately:
# the structural half of this check is precise on marketing prose and wrong four times in ten on
# reference documentation, so it runs where it is right and the site runs the rest.
./scripts/check-slop.py

echo "▶ no-defect-recounts"
./scripts/check-no-defect-recounts.sh

echo "▶ no-rationale-in-copy"
./scripts/check-no-rationale-in-copy.py

echo "▶ console-matches-command"
# A block pasted from a slightly different run is invisible to review: the prose is right, the
# output is real, and the only wrong part is which command produced it.
./scripts/check-console-matches-command.py

echo "▶ tutorial-tape"
# The recording types the tutorial's commands, so a re-pin that edits only the page would leave it
# recording another release.
./scripts/check-tutorial-tape.py

echo "▶ spelling"
./scripts/check-spelling.sh

echo "▶ numbers"
./scripts/check-numbers.py

echo "▶ changelog"
./scripts/changelog.sh check
# Against the commit this branch left main at, so the question is what this change did rather than
# what the tree contains. On main itself the diff is empty and the check has nothing to say.
if base=$(git merge-base origin/main HEAD 2>/dev/null); then
	git diff --name-only "$base" HEAD | ./scripts/check-changelog-earns-it.sh
fi

echo "▶ govulncheck"
if vulncheck="$(tool govulncheck)"; then
	if ! "$vulncheck" ./...; then
		# govulncheck reads the standard library of the Go that runs it. On another patch release than
		# CI's, it reports advisories CI does not, which read like a defect in the change being gated.
		have="$(go env GOVERSION)"
		pin="go$(sed -n 's/^  GO_VERSION: "\(.*\)"$/\1/p' .github/workflows/ci.yml)"
		if [ "$have" != "$pin" ]; then
			echo "  this ran on $have and CI builds with $pin: install $pin and run the gate again" >&2
		fi
		exit 1
	fi
else
	echo "  govulncheck not installed, skipping (CI still enforces it)"
	skipped+=(govulncheck)
fi

if [ ${#skipped[@]} -gt 0 ]; then
	echo "✓ gate passed without ${skipped[*]}: install them, or CI runs what this did not"
else
	echo "✓ gate passed"
fi
