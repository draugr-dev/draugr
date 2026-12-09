package scanners

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/credential"
	"github.com/draugr-dev/draugr/pkg/plugin"
)

// securedSpec has a GET that needs the credential by the document's default (/me), one that makes
// it optional (/books), one with a path parameter (/users/{id}), and a POST that needs it (/login).
const securedSpec = `openapi: 3.0.0
info: {title: t, version: "1"}
security:
  - bearerAuth: []
paths:
  /users/{id}:
    get:
      parameters: [{name: id, in: path, required: true, schema: {type: string, example: "1"}}]
      responses: {"200": {description: ok}}
  /me:
    get:
      responses: {"200": {description: ok}}
  /books:
    get:
      security: [{}, {bearerAuth: []}]
      responses: {"200": {description: ok}}
  /login:
    post:
      responses: {"200": {description: ok}}
`

// The operation checked is a GET that needs the credential, has no path parameter, and that the scan
// keeps; the first by path where several qualify.
func TestSecuredGet(t *testing.T) {
	for _, tc := range []struct {
		name, spec string
		methods    []string
		want       string
	}{
		{"the document's default security", securedSpec, []string{"get", "post"}, "/me"},
		{"an operation's own security", `openapi: 3.0.0
paths:
  /z: {get: {security: [{key: []}], responses: {"200": {description: ok}}}}
  /a: {get: {responses: {"200": {description: ok}}}}
`, []string{"get"}, "/z"},
		{"an operation that opts out", `openapi: 3.0.0
security: [{key: []}]
paths:
  /public: {get: {security: [], responses: {"200": {description: ok}}}}
`, []string{"get"}, ""},
		{"the first by path", `openapi: 3.0.0
security: [{key: []}]
paths:
  /orders: {get: {responses: {"200": {description: ok}}}}
  /account: {get: {responses: {"200": {description: ok}}}}
`, []string{"get"}, "/account"},
		{"GET left out of the scan", securedSpec, []string{"post"}, ""},
		{"no security anywhere", `openapi: 3.0.0
paths:
  /a: {get: {responses: {"200": {description: ok}}}}
`, []string{"get"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := prepareSpec(writeSpec(t, tc.spec), "http://api.test", tc.methods)
			if err != nil {
				t.Fatal(err)
			}
			defer spec.Cleanup()
			if spec.Secured != tc.want {
				t.Errorf("Secured = %q, want %q", spec.Secured, tc.want)
			}
		})
	}
}

// credentialScanner fakes Nuclei and answers the credential check with before, then after, and
// records the URLs it was asked for.
func credentialScanner(t *testing.T, before, after int, failBefore error) (nucleiScanner, *[]string, *bool) {
	t.Helper()
	t.Setenv("DRAUGR_TEST_API_TOKEN", "s3cret-value")
	t.Setenv(credential.TokenEnvsVar, "DRAUGR_TEST_API_TOKEN")
	var asked []string
	ran := false
	s := nucleiScanner{
		info: NewNuclei().Info(),
		run: func(context.Context, []string) ([]byte, error) {
			ran = true
			return []byte(`{"template-id":"t","matched-at":"http://api.test/me","info":{"name":"T","severity":"high"}}`), nil
		},
		credential: func(_ context.Context, url, header string) (int, error) {
			if header != "Authorization: Bearer s3cret-value" {
				t.Errorf("credential check sent %q, want the scan's header", header)
			}
			asked = append(asked, url)
			if len(asked) == 1 {
				return before, failBefore
			}
			return after, nil
		},
	}
	return s, &asked, &ran
}

func authenticatedHost(t *testing.T, spec string) plugin.HostTarget {
	t.Helper()
	h := plugin.HostTarget{URL: "http://api.test",
		Auth: &plugin.HostAuth{Kind: "bearer", TokenEnv: "DRAUGR_TEST_API_TOKEN"}} // #nosec G101 -- the name of an environment variable
	if spec != "" {
		h.Spec = &plugin.HostSpec{Path: writeSpec(t, spec), Methods: []string{"get"}}
	}
	return h
}

// A credential that worked before the scan and not after it leaves the scan partial, its findings
// kept, with the operation and both statuses named, and the report no longer reads as authenticated
// throughout.
func TestAScanWhoseCredentialStopsWorkingIsPartial(t *testing.T) {
	s, asked, _ := credentialScanner(t, 200, 500, nil)
	rep, err := s.Scan(context.Background(), authenticatedHost(t, securedSpec), nil)
	partial, ok := errors.AsType[*plugin.PartialScanError](err)
	if !ok {
		t.Fatalf("err = %v, want a partial scan", err)
	}
	// One finding from each of the spec scan's two runs.
	if len(partial.Report.Results) != 2 || len(rep.Results) != 2 {
		t.Errorf("findings: %d in the error, %d returned, want both runs' kept", len(partial.Report.Results), len(rep.Results))
	}
	for _, want := range []string{"$DRAUGR_TEST_API_TOKEN stopped working during the scan of http://api.test",
		"GET /me answered 200 before it and 500 after it",
		"cannot refresh it, so give it a lifetime longer than the scan",
		"take that operation out of the spec document"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "s3cret-value") {
		t.Errorf("the error carries the credential: %v", err)
	}
	if got := provenanceField(rep, "authenticated"); got != "bearer, until the credential stopped working" {
		t.Errorf("authenticated = %q", got)
	}
	if got := provenanceField(rep, "credentialCheck"); got != "GET /me answered 200 before the scan and 500 after it" {
		t.Errorf("credentialCheck = %q", got)
	}
	if len(*asked) != 2 || (*asked)[0] != "http://api.test/me" || (*asked)[1] != "http://api.test/me" {
		t.Errorf("asked %v, want /me before and after", *asked)
	}
}

// A credential refused before the scan stops it before Nuclei sends a probe, as an empty one does.
func TestACredentialRefusedBeforeTheScanStopsIt(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		s, asked, ran := credentialScanner(t, status, 0, nil)
		_, err := s.Scan(context.Background(), authenticatedHost(t, securedSpec), nil)
		if err == nil || !strings.Contains(err.Error(), "GET /me on http://api.test answered "+http.StatusText(status)[:0]) ||
			!strings.Contains(err.Error(), "so this scan would run unauthenticated") {
			t.Errorf("%d: err = %v, want the scan refused", status, err)
		}
		if *ran {
			t.Errorf("%d: nuclei ran", status)
		}
		if len(*asked) != 1 {
			t.Errorf("%d: asked %v, want once", status, *asked)
		}
	}
}

// What the report records for each outcome of the check, and that only a lost credential fails.
func TestTheCredentialCheckIsRecorded(t *testing.T) {
	for _, tc := range []struct {
		name          string
		spec          string
		before, after int
		failBefore    error
		want          string
	}{
		{"worked throughout", securedSpec, 200, 200, nil, "GET /me answered 200 before the scan and after it"},
		{"answered otherwise before", securedSpec, 404, 0, nil,
			"GET /me answered 404 before the scan, so the check could not tell whether the credential works"},
		{"could not be requested", securedSpec, 0, 0, errors.New("connection reset"),
			"GET /me could not be requested: connection reset"},
		{"no secured GET", "openapi: 3.0.0\npaths:\n  /a: {get: {responses: {\"200\": {description: ok}}}}\n", 0, 0, nil,
			"not made: the spec marks no GET operation without path parameters as needing a credential"},
		{"no spec", "", 0, 0, nil,
			"not made: the host declares no spec, so no operation is known to need the credential"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _ := credentialScanner(t, tc.before, tc.after, tc.failBefore)
			rep, err := s.Scan(context.Background(), authenticatedHost(t, tc.spec), nil)
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if got := provenanceField(rep, "credentialCheck"); got != tc.want {
				t.Errorf("credentialCheck = %q, want %q", got, tc.want)
			}
			if got := provenanceField(rep, "authenticated"); got != "bearer" {
				t.Errorf("authenticated = %q, want bearer", got)
			}
		})
	}
}

// An anonymous scan makes no check and records none.
func TestAnAnonymousScanMakesNoCredentialCheck(t *testing.T) {
	s, asked, _ := credentialScanner(t, 200, 200, nil)
	host := authenticatedHost(t, securedSpec)
	host.Auth = nil
	rep, err := s.Scan(context.Background(), host, nil)
	if err != nil || len(*asked) != 0 || provenanceField(rep, "credentialCheck") != "" {
		t.Errorf("err %v, asked %v, field %q, want no check", err, *asked, provenanceField(rep, "credentialCheck"))
	}
}

// A request that fails after the scan is said, and leaves the scan whole: the credential was not
// shown to fail.
func TestACheckThatCannotBeRequestedAfterTheScanIsSaid(t *testing.T) {
	c := credentialCheck{path: "/me", before: 200, err: errors.New("timeout")}
	if c.lost() {
		t.Error("lost, want not shown")
	}
	if got := c.field(); got != "GET /me answered 200 before the scan and could not be requested after it: timeout" {
		t.Errorf("field = %q", got)
	}
}

// The request sends the header, returns the status, and does not follow a redirect to a login page.
func TestNucleiCredentialStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/login":
			w.WriteHeader(http.StatusOK)
		case r.Header.Get("Authorization") != "Bearer tok":
			http.Redirect(w, r, "/login", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()
	if got, err := nucleiCredentialStatus(context.Background(), srv.URL+"/me", "Authorization: Bearer tok"); err != nil || got != http.StatusNoContent {
		t.Errorf("with the credential: %d, %v; want 204", got, err)
	}
	if got, err := nucleiCredentialStatus(context.Background(), srv.URL+"/me", ""); err != nil || got != http.StatusFound {
		t.Errorf("without it: %d, %v; want the redirect, not the login page", got, err)
	}
	if _, err := nucleiCredentialStatus(context.Background(), "http://[::1", ""); err == nil {
		t.Error("an address that cannot be requested: no error")
	}
}

// The scanner Draugr registers makes the check.
func TestNewNucleiChecksTheCredential(t *testing.T) {
	if NewNuclei().(nucleiScanner).credential == nil {
		t.Error("NewNuclei makes no credential check")
	}
}
