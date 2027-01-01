package scanners

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

// gosec's G101 reports a string given to a name such as `token` or `password`, whatever the string
// is, so `tokenURL = "https://oauth2.googleapis.com/token"` is reported as a hard-coded credential.
// Where the value itself shows that it is something else, the finding ranks one level lower and says
// what the value is. Everything else keeps its rank: a single word such as `invalid_credentials` can
// be a password, and a sentence can be a passphrase, so neither proves anything.

// gosecCredentialMessage is what gosec says of a value it reports for its name alone. For a value in
// the format of a known key it adds which, as in "Potential hardcoded credentials: Slack Token", and
// such a value is never lowered.
const gosecCredentialMessage = "Potential hardcoded credentials"

// gosecCredentialName is the pattern gosec tests a name against (NewHardcodedCredentials,
// rules/hardcoded_credentials.go, v2.31.0). Draugr offers no setting that changes it.
var gosecCredentialName = regexp.MustCompile(`(?i)passwd|pass|password|pwd|secret|token|pw|apiKey|bearer|cred`)

// gosecCredentialLength is the shortest value gosec reports, in bytes (minEntropyLength, same file).
const gosecCredentialLength = 8

// rateCredentialValues lowers each G101 result in rep by one level where every value it can be about
// is a path, a URL or a SQL statement that holds no credential. Locations are relative to dir. A file
// that cannot be read or parsed leaves its results as gosec rated them.
func rateCredentialValues(rep *sarif.Report, dir string) {
	if dir == "" {
		return
	}
	files := map[string]map[int][]string{}
	for i := range rep.Results {
		r := &rep.Results[i]
		uri := r.Location.URI
		if r.RuleID != "G101" || r.Message != gosecCredentialMessage || r.HasScore ||
			!filepath.IsLocal(filepath.FromSlash(uri)) {
			continue
		}
		values, seen := files[uri]
		if !seen {
			values = credentialValues(filepath.Join(dir, filepath.FromSlash(uri)))
			files[uri] = values
		}
		if detail := notCredentials(values[r.Location.StartLine]); detail != "" {
			r.Rating = newRating(r.Severity("").Deescalate(), nil, detail)
		}
	}
}

// notCredentials says what the values are, as "value is a path" or "values are a path and a URL", or
// "" where there is none or any of them could be a credential.
func notCredentials(values []string) string {
	var shapes []string
	for _, v := range values {
		shape := valueShape(v)
		if shape == "" {
			return ""
		}
		if !slices.Contains(shapes, shape) {
			shapes = append(shapes, shape)
		}
	}
	switch len(shapes) {
	case 0:
		return ""
	case 1:
		return "value is " + shapes[0]
	}
	slices.Sort(shapes)
	last := len(shapes) - 1
	return "values are " + strings.Join(shapes[:last], ", ") + " and " + shapes[last]
}

// credentialValues reads the Go file at path and returns, by line, each string G101 can report a
// statement starting there for. It reads the four nodes gosec's rule does, the way the rule does: an
// assignment, a declaration, a comparison, and the keyed elements of a composite literal. gosec
// reports the statement and not which of its values it meant, so all of them are returned.
func credentialValues(path string) map[int][]string {
	src, err := os.ReadFile(path) // #nosec G304 -- a file gosec reported a result in, under the checkout
	if err != nil {
		return nil
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
	if err != nil {
		return nil
	}
	out := map[int][]string{}
	add := func(at ast.Node, e ast.Expr) {
		if v, ok := stringLiteral(e); ok && len(v) >= gosecCredentialLength {
			line := fset.Position(at.Pos()).Line
			out[line] = append(out[line], v)
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			if slices.ContainsFunc(n.Lhs, namesCredential) {
				for _, e := range n.Rhs {
					add(n, e)
				}
			}
		case *ast.ValueSpec:
			for i, name := range n.Names {
				if len(n.Values) > 0 && namesCredential(name) {
					add(n, n.Values[min(i, len(n.Values)-1)])
				}
			}
		case *ast.BinaryExpr:
			if (n.Op == token.EQL || n.Op == token.NEQ) && (namesCredential(n.X) || namesCredential(n.Y)) {
				add(n, n.X)
				add(n, n.Y)
			}
		case *ast.CompositeLit:
			for _, elt := range n.Elts {
				kv, ok := elt.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				if key, ok := stringLiteral(kv.Key); ok && gosecCredentialName.MatchString(key) || namesCredential(kv.Key) {
					add(n, kv.Value)
				}
			}
		}
		return true
	})
	return out
}

// namesCredential reports whether e is a name gosec takes for a credential's: a variable, a field such
// as `cfg.Password`, or an element such as `m["password"]`.
func namesCredential(e ast.Expr) bool {
	name := ""
	switch e := e.(type) {
	case *ast.Ident:
		name = e.Name
	case *ast.SelectorExpr:
		name = e.Sel.Name
	case *ast.IndexExpr:
		name, _ = stringLiteral(e.Index)
	}
	return gosecCredentialName.MatchString(name)
}

func stringLiteral(e ast.Expr) (string, bool) {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	v, err := strconv.Unquote(lit.Value)
	return v, err == nil
}

// valueShape names what a whole value is where that shows it is no credential, or "".
func valueShape(v string) string {
	switch {
	case plainURL(v):
		return "a URL"
	case plainPath(v):
		return "a path"
	case plainSQL(v):
		return "a SQL statement"
	}
	return ""
}

// pathWord is one word of a path segment: `oauth2`, `token`, `GetUserToken`. A key is one long run that
// mixes letters and digits or changes case at random, which this does not match: each part that starts
// with a capital has two lower-case letters or more after it.
var pathWord = regexp.MustCompile(`^[A-Z]?[a-z]{2,}(?:[A-Z][a-z]{2,})*[0-9]{0,2}$`)

// pathVersion is a version as a segment, `v1` or `v2.0`.
var pathVersion = regexp.MustCompile(`^v[0-9]{1,2}(?:\.[0-9]{1,2})*$`)

// The bounds that tell a word from a key of lower-case letters. Of the words in 130,000 URLs and paths
// in Go modules, 96 in 100 are within them, and of random strings none of 17 letters or more, 7 in 100
// of 16 and 23 in 100 of 10 (2026-12-31). A word outside them keeps its finding's rank.
const (
	// longestPathWord bounds a whole word, `resourceGroupName`.
	longestPathWord = 24
	// longestLetterRun bounds each part of it that is in one case, `resource`.
	longestLetterRun = 16
	// shortLetterRun is the length up to which a part may hold any letters, `https` or `bcrypt`.
	shortLetterRun = 8
)

// letterRun is a part of a word in one case, with its capital if it has one.
var letterRun = regexp.MustCompile(`[A-Z]?[a-z]+`)

// fourConsonants is a run English seldom has and a random string of letters nearly always does. A `y`
// counts as a vowel.
var fourConsonants = regexp.MustCompile(`(?i)[bcdfghjklmnpqrstvwxz]{4}`)

// readsAsWord reports whether word is one or more words run together, rather than a key.
func readsAsWord(word string) bool {
	if len(word) > longestPathWord || !pathWord.MatchString(word) {
		return false
	}
	for _, run := range letterRun.FindAllString(word, -1) {
		if len(run) > longestLetterRun || len(run) > shortLetterRun && fourConsonants.MatchString(run) {
			return false
		}
	}
	return true
}

// plainSegments reports whether every segment of a path reads as words, joined by `-`, `_` or `.`, or
// is a parameter such as `:id` or `{id}`.
//
// A secret can be a path or stand in one: base64 may start with a slash, and whoever holds a chat
// webhook's address can post to it.
func plainSegments(path string) bool {
	for segment := range strings.SplitSeq(path, "/") {
		segment = strings.TrimPrefix(segment, ":")
		if inner, ok := strings.CutPrefix(segment, "{"); ok {
			segment = strings.TrimSuffix(inner, "}")
		}
		segment = strings.TrimPrefix(segment, ".")
		if pathVersion.MatchString(segment) {
			continue
		}
		words := strings.FieldsFunc(segment, func(r rune) bool { return r == '-' || r == '_' || r == '.' })
		if len(words) == 0 {
			return false
		}
		for _, word := range words {
			if !readsAsWord(word) {
				return false
			}
		}
	}
	return true
}

// plainPath is a path from the root or from the directory it is read in, of two segments or more. One
// segment, such as `/hunter`, is a word with a slash before it.
func plainPath(v string) bool {
	rest, ok := strings.CutPrefix(v, "/")
	if !ok {
		rest, ok = strings.CutPrefix(v, "./")
	}
	for up := !ok; up; {
		if rest, up = strings.CutPrefix(rest, "../"); up {
			ok = true
		}
	}
	rest = strings.TrimSuffix(rest, "/")
	return ok && strings.Contains(rest, "/") && plainSegments(rest)
}

// plainHost reports whether every part of a host name reads as words. A service can give each webhook
// or project a host of its own, and the name is then the secret.
func plainHost(host string) bool {
	for label := range strings.SplitSeq(host, ".") {
		for word := range strings.SplitSeq(label, "-") {
			if !readsAsWord(word) {
				return false
			}
		}
	}
	return true
}

// plainURL is an http or https URL with no user, query or fragment, whose host and path read as words.
func plainURL(v string) bool {
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || !plainHost(u.Hostname()) ||
		u.User != nil || strings.ContainsAny(v, "?#@") {
		return false
	}
	path := strings.Trim(u.EscapedPath(), "/")
	return path == "" || plainSegments(path)
}

// sqlStatement is the start of a SQL statement, through the word that tells it from a sentence.
var sqlStatement = regexp.MustCompile(`(?is)^(?:select\s.+\sfrom\s|insert\s+into\s|update\s.+\sset\s|delete\s+from\s|create\s+(?:table|index|unique\s+index|trigger|view)\s|alter\s+table\s)`)

// sqlComment is a comment line above the statement, where sqlc writes the query's name.
var sqlComment = regexp.MustCompile(`^\s*--[^\n]*\n`)

// sqlFreeText is where a statement can hold any text at all: a quoted string, PostgreSQL's `$$` or
// `$tag$` quotes, a hex value, or a comment. MySQL starts a comment with `#` too, so PostgreSQL's
// operators that hold one, such as `#>`, count as well.
var sqlFreeText = regexp.MustCompile("(?i)['\"#]|\\$[A-Za-z_]*\\$|--|/\\*|\\b0x[0-9a-f]")

// plainComment is a comment line above a statement that holds letters alone, as the name sqlc
// writes there is: `-- name: GetUserByID :one`.
var plainComment = regexp.MustCompile(`^\s*--[A-Za-z\s:.,()_-]*$`)

// plainSQL is a SQL statement that holds no text of its writer's own, since the text could be a
// password. It also has to hold a character of SQL's own, which a passphrase such as "select one from many" does not.
func plainSQL(v string) bool {
	for {
		at := sqlComment.FindStringIndex(v)
		if at == nil {
			break
		}
		if !plainComment.MatchString(v[:at[1]]) {
			return false
		}
		v = v[at[1]:]
	}
	v = strings.TrimSpace(v)
	return sqlStatement.MatchString(v) && !sqlFreeText.MatchString(v) && strings.ContainsAny(v, "=(,*?;")
}
