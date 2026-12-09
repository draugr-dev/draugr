package scanners

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// nucleiCredentialTimeout bounds each request of the credential check.
const nucleiCredentialTimeout = 15 * time.Second

// nucleiCredentialStatus sends one GET to url with the scan's header line and returns the status
// it answered with.
//
// A redirect is not followed: an operation that needs a credential and redirects a request without
// one to a login page answers 3xx, and following it would read the login page's 200 as the
// credential working.
func nucleiCredentialStatus(ctx context.Context, url, header string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, nucleiCredentialTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	if name, value, ok := strings.Cut(header, ":"); ok {
		req.Header.Set(strings.TrimSpace(name), strings.TrimSpace(value))
	}
	client := &http.Client{
		Transport:     &http.Transport{Proxy: http.ProxyFromEnvironment},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	return resp.StatusCode, resp.Body.Close()
}

// securedGet is the path of the operation the credential check requests: the first, by path, GET
// operation the specification marks as needing a credential and whose path has no parameter to
// fill. Empty where it has none.
//
// An operation needs a credential where its own security requirements, or the document's where it
// declares none, list at least one and none of them is empty: an empty requirement, `{}`, makes the
// credential optional, and an operation that answers without one says nothing about whether it
// works.
//
// Only a GET the scan keeps is chosen, so the check sends nothing the scan does not already send.
func securedGet(doc map[string]any, paths map[string]any) string {
	global, globalSet := doc["security"]
	var candidates []string
	for path, item := range paths {
		if strings.Contains(path, "{") {
			continue
		}
		ops, ok := item.(map[string]any)
		if !ok {
			continue
		}
		for key, raw := range ops {
			if strings.ToLower(key) != "get" {
				continue
			}
			op, _ := raw.(map[string]any)
			req, set := op["security"]
			if !set {
				req, set = global, globalSet
			}
			if set && needsCredential(req) {
				candidates = append(candidates, path)
			}
		}
	}
	if len(candidates) == 0 {
		return ""
	}
	sort.Strings(candidates)
	return candidates[0]
}

// needsCredential reports whether a list of security requirements makes a credential required: it
// holds at least one, and none is the empty requirement that makes it optional.
func needsCredential(raw any) bool {
	list, ok := raw.([]any)
	if !ok || len(list) == 0 {
		return false
	}
	for _, entry := range list {
		req, ok := entry.(map[string]any)
		if !ok || len(req) == 0 {
			return false
		}
	}
	return true
}

// credentialCheck is what an authenticated scan learned about its credential: the operation it
// requested, and what it answered before the scan and after it.
type credentialCheck struct {
	// path is the operation requested; empty where none could be, and notMade says why.
	path    string
	notMade string
	// before and after are the statuses, 0 where that request was not sent or failed; err is the
	// failure of the request that failed.
	before, after int
	err           error
	// variable names where the credential came from, for the errors; never its value.
	variable string
}

// rejected reports whether a status says the credential was refused: 401 or 403.
func rejected(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden
}

// worked reports whether the credential answered before the scan: a status below 400 that a
// request with it drew.
func (c credentialCheck) worked() bool { return c.before > 0 && c.before < 400 }

// lost reports whether the credential worked before the scan and not after it. Any status from 400
// on counts, not only 401 and 403: an application whose session store was reset can answer a token
// it no longer knows with a 500.
func (c credentialCheck) lost() bool { return c.worked() && c.after >= 400 }

// field is the check as the report's provenance records it.
func (c credentialCheck) field() string {
	switch {
	case c.notMade != "":
		return "not made: " + c.notMade
	case c.err != nil && c.before == 0:
		return fmt.Sprintf("GET %s could not be requested: %v", c.path, c.err)
	case !c.worked():
		return fmt.Sprintf("GET %s answered %d before the scan, so the check could not tell whether the credential works", c.path, c.before)
	case c.err != nil:
		return fmt.Sprintf("GET %s answered %d before the scan and could not be requested after it: %v", c.path, c.before, c.err)
	case c.before == c.after:
		return fmt.Sprintf("GET %s answered %d before the scan and after it", c.path, c.before)
	}
	return fmt.Sprintf("GET %s answered %d before the scan and %d after it", c.path, c.before, c.after)
}

// lostError is the scan's error when the credential stopped working during it.
func (c credentialCheck) lostError(endpoint string) error {
	return fmt.Errorf("the credential from $%s stopped working during the scan of %s: GET %s answered %d "+
		"before it and %d after it, so the operations that need it may have been tested signed out. "+
		"Its findings are kept. A token that expires before the scan ends is the usual cause: the scan reads "+
		"$%s once and cannot refresh it, so give it a lifetime longer than the scan. If the spec holds an "+
		"operation that logs out, resets data or revokes the credential, take that operation out of the spec "+
		"document, since spec.methods chooses methods, not operations. Then rerun",
		c.variable, endpoint, c.path, c.before, c.after, c.variable)
}

// rejectedError is the scan's error when the credential is refused before the scan starts.
func (c credentialCheck) rejectedError(endpoint string) error {
	return fmt.Errorf("nuclei: GET %s on %s answered %d with the credential from $%s, so this scan would run "+
		"unauthenticated and report on what an anonymous request reaches. Check the credential is current "+
		"and valid for this endpoint", c.path, endpoint, c.before, c.variable)
}
