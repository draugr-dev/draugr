package scanners

import (
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

// rootUserResult is the DS-0002 result withRootUserEvidence leaves for the Dockerfile in files.
func rootUserResult(t *testing.T, dockerfile string, files map[string]string) sarif.Result {
	t.Helper()
	out, err := withRootUserEvidence([]byte(rootUserSARIF(dockerfile)), writeTree(t, files))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := sarif.FromSARIF(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rep.Results {
		if r.RuleID == "DS-0002" {
			return r
		}
	}
	t.Fatal("no DS-0002 result")
	return sarif.Result{}
}

// An image whose final stage starts from distroless's nonroot tag names that base in place of the
// request for a USER, at the FROM that brings it in.
func TestABaseImageThatSetsAUserIsNamed(t *testing.T) {
	const digest = "@sha256:0000000000000000000000000000000000000000000000000000000000000000"
	for name, tc := range map[string]struct {
		src, image string
		line       int
	}{
		"final stage": {"FROM golang:1.27 AS build\nRUN go build -o /app .\n\nFROM gcr.io/distroless/static:nonroot\n" +
			"COPY --from=build /app /app\nENTRYPOINT [\"/app\"]\n", "gcr.io/distroless/static:nonroot", 4},
		"debug tag, platform and digest": {"# app\nFROM --platform=linux/amd64 gcr.io/distroless/base-debian13:debug-nonroot" + digest + "\n",
			"gcr.io/distroless/base-debian13:debug-nonroot" + digest, 2},
		"through an earlier stage, names compared without case": {"FROM gcr.io/distroless/cc-debian12:nonroot AS Base\n" +
			"FROM base\nENTRYPOINT [\"/app\"]\n", "gcr.io/distroless/cc-debian12:nonroot", 1},
		"a user set in a stage the image does not start from": {"FROM alpine AS build\nUSER root\n" +
			"FROM gcr.io/distroless/static:nonroot\n", "gcr.io/distroless/static:nonroot", 3},
	} {
		t.Run(name, func(t *testing.T) {
			r := rootUserResult(t, "deploy/Dockerfile", map[string]string{"deploy/Dockerfile": tc.src})
			want := sarif.BaseUser{Image: tc.image, User: "nonroot", File: "deploy/Dockerfile", Line: tc.line}
			if r.BaseUser == nil || *r.BaseUser != want {
				t.Fatalf("baseUser = %+v, want %+v", r.BaseUser, want)
			}
			if r.PrivilegeDrop != nil {
				t.Errorf("privilegeDrop = %+v beside a base image's user", r.PrivilegeDrop)
			}
			tag, _, _ := strings.Cut(tc.image, "@")
			if want := tag + " already sets the user nonroot, so the image does not run as root"; r.Detail != want {
				t.Errorf("detail = %q, want %q", r.Detail, want)
			}
		})
	}
}

// Every other Dockerfile leaves the finding as Trivy wrote it: a base that is root or whose user the
// file does not say, a USER after the base, and a base only an unused stage starts from.
func TestABaseImageOfUnknownUserLeavesTheFinding(t *testing.T) {
	for name, src := range map[string]string{
		"root tag":                     "FROM gcr.io/distroless/static:latest\n",
		"no tag":                       "FROM gcr.io/distroless/static\n",
		"digest alone":                 "FROM gcr.io/distroless/static@sha256:00\n",
		"USER root after it":           "FROM gcr.io/distroless/static:nonroot\nUSER root\n",
		"USER root in the stage used":  "FROM gcr.io/distroless/static:nonroot AS base\nUSER 0\nFROM base\n",
		"another publisher's nonroot":  "FROM example.com/distroless/static:nonroot\n",
		"a repository named nonroot":   "FROM example.com/nonroot:1\n",
		"a tag from a variable":        "ARG TAG=nonroot\nFROM gcr.io/distroless/static:${TAG}\n",
		"an image name from one":       "ARG IMG=static\nFROM gcr.io/distroless/$IMG:nonroot\n",
		"only an earlier stage":        "FROM gcr.io/distroless/static:nonroot AS certs\nFROM alpine:3.22\n",
		"no FROM":                      "COPY a b\n",
		"a FROM with nothing after it": "FROM --platform=linux/amd64\n",
		"a heredoc":                    "FROM gcr.io/distroless/static:nonroot\nRUN <<EOT\nUSER root\nEOT\n",
	} {
		t.Run(name, func(t *testing.T) {
			before, err := sarif.FromSARIF([]byte(rootUserSARIF("Dockerfile")))
			if err != nil {
				t.Fatal(err)
			}
			r := rootUserResult(t, "Dockerfile", map[string]string{"Dockerfile": src})
			if r.BaseUser != nil {
				t.Errorf("baseUser = %+v, want none", r.BaseUser)
			}
			if r.Detail != before.Results[0].Detail {
				t.Errorf("detail = %q, want Trivy's %q", r.Detail, before.Results[0].Detail)
			}
		})
	}
	if r := rootUserResult(t, "Dockerfile", nil); r.BaseUser != nil {
		t.Errorf("a Dockerfile that cannot be read gives %+v", r.BaseUser)
	}
}

// The record survives being written to SARIF and read back, which every report goes through.
func TestTheBaseImageUserSurvivesTheReport(t *testing.T) {
	r := rootUserResult(t, "Dockerfile", map[string]string{"Dockerfile": "FROM gcr.io/distroless/static:nonroot\n"})
	b, err := sarif.Report{Tool: "Trivy", Results: []sarif.Result{r}}.MarshalSARIF()
	if err != nil {
		t.Fatal(err)
	}
	back, err := sarif.FromSARIF(b)
	if err != nil {
		t.Fatal(err)
	}
	if got := back.Results[0].BaseUser; got == nil || *got != *r.BaseUser {
		t.Errorf("read back baseUser = %+v, want %+v", got, r.BaseUser)
	}
}
