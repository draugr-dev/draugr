package scanners

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

func TestValueShape(t *testing.T) {
	for v, want := range map[string]string{ // #nosec G101 -- made-up values, some in the form of a secret
		"/settings/security/password":        "a path",
		"/.well-known/jmap":                  "a path",
		"/api/v1/desktop/wallpaper/":         "a path",
		"/users/:id/token":                   "a path",
		"/users/{id}/token":                  "a path",
		"./config/token.json":                "a path",
		"../../config/token.json":            "a path",
		"/notificator.auth.Auth/GetTokenFor": "a path",

		"https://oauth2.googleapis.com/token":                        "a URL",
		"https://account.apple.com":                                  "a URL",
		"http://localhost:8080/oauth/token/":                         "a URL",
		"https://login.microsoftonline.com/common/oauth2/v2.0/token": "a URL",

		"SELECT id, token FROM tokens WHERE id = $1":              "a SQL statement",
		"-- name: GetToken :one\n-- by id\nselect *\nfrom tokens": "a SQL statement",
		"-- name: GetTokenByID :one\nselect * from tokens":        "a SQL statement",
		"SELECT id FROM tokens WHERE id = $1 AND app = $2":        "a SQL statement",
		"\n\tUPDATE tokens\n\tSET used_at = ?":                    "a SQL statement",
		"INSERT INTO tokens (id) VALUES (?)":                      "a SQL statement",
		"DELETE FROM tokens WHERE id = ?":                         "a SQL statement",
		"CREATE TABLE IF NOT EXISTS tokens (id TEXT)":             "a SQL statement",

		// One word, or a sentence, can be a password.
		"invalid_credentials":            "",
		"correct horse battery staple":   "",
		"select one from many":           "",
		"/hunter":                        "",
		"/hunter/":                       "",
		"../hunter":                      "",
		"hunter/two":                     "",
		"select":                         "",
		"/":                              "",
		"/-/-":                           "",
		"/auth//token":                   "",
		"/etc/../token":                  "",
		"ftp://example.com/token":        "",
		"https:///token":                 "",
		"https://example.com/%zz/tokens": "",

		// A key in the form of a path, and a URL that is itself the secret.
		"/9j/4AAQSkZJRgABAQEAYABgAAD/2wBD":  "",
		"/kQzVbTnWp/xLrMdSfGh/token":        "",
		"/abcdefghijklmnopqrstuvwxyz/token": "",
		"https://hooks.example.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX": "",
		"https://chat.example.com/api/webhooks/1234567890/aB3dE6gH9jK2mN5pQ8sT":           "",

		// A service can give each webhook a host of its own, and a key can be letters alone.
		"https://2aabfe228f219e9cb0eb53f16947ccf2.ingest.example.com/api": "",
		"https://fomrienriwnlvmhecfeh.hooks.example.com/run":              "",
		"https://hooks-vhapsfjrtaen.example.com/run":                      "",
		"https://hooks.example.com/run/vhapsfijaenrltskewqt":              "",
		"https://hooks.example.com/run/vhapsfjrtaen":                      "",
		"https://hooks.example.com/run/banamerolisutakep":                 "",
		"/hooks/vhapsfjrtaen/token":                                       "",
		"https://10.0.0.1/token":                                          "",
		// Words that are long, or that run several together, are still words.
		"https://management.example.com/resourceGroupName/authentication": "a URL",
		"https://auth-service.example.com/oauth2/token":                   "a URL",

		// A URL that carries a credential, or may.
		"https://user:hunter2@example.com/token": "",
		"https://user@example.com/token":         "",
		"https://example.com/token?key=hunter2":  "",
		"https://example.com/token?":             "",
		"https://example.com/token#hunter2":      "",

		// SQL that sets one.
		"ALTER USER app WITH PASSWORD 'hunter2'":              "",
		"UPDATE users SET password = 'hunter2'":               "",
		`INSERT INTO users (password) VALUES ("hunter2")`:     "",
		"INSERT INTO users (password) VALUES ($$hunter2$$)":   "",
		"INSERT INTO users (password) VALUES ($a$hunter2$a$)": "",
		"UPDATE users SET token = $1 -- was hunter2":          "",
		"UPDATE users SET token = $1 /* was hunter2 */":       "",
		"SELECT id FROM tokens WHERE id = ? # was hunter2":    "",
		"SELECT id FROM tokens WHERE k = 0x68756e7465723232":  "",
		"-- was hunter2\nUPDATE users SET token = $1":         "",
		"-- a comment and nothing else\n":                     "",
		"-- name: GetToken :one\nhunter2 = the password here": "",
	} {
		if got := valueShape(v); got != want {
			t.Errorf("valueShape(%q) = %q, want %q", v, got, want)
		}
	}
}

// ratedStatements is a Go file with one statement gosec reports on each line that says how it should
// rank: `lower` with the detail, or `keep`.
const ratedStatements = `package a

const tokenPath = "/settings/security/token" // lower: value is a path
const password = "hunter2hunter2" // keep
const secretA, secretB = "/auth/token/new", "hunter2hunter2" // keep
const secretC, id = "/auth/token/new", "hunter2hunter2" // lower: value is a path
var tokenX, tokenY string

func f(cfg struct{ Password, TokenURL, Name string }, m map[string]string) bool {
	tokenURL := "https://example.com/oauth/token" // lower: value is a URL
	passwd, n := "/auth/token/new", "hunter2hunter2" // keep
	cfg.TokenURL = "https://example.com/oauth/token" // lower: value is a URL
	cfg.Password, n = "hunter2hunter2", "/auth/token/new" // keep
	m["token"] = "/auth/token/new" // lower: value is a path
	_ = endpoint{TokenURL: "https://example.com/token", SecretPath: "/auth/token/new"} // lower: values are a URL and a path
	_ = endpoint{TokenURL: "https://example.com/token", Name: "hunter2hunter2"} // lower: value is a URL
	_ = endpoint{TokenURL: "https://example.com/token", Secret: "hunter2hunter2"} // keep
	_ = endpoint{TokenURL: "https://example.com/token", Secret: "short"} // lower: value is a URL
	_ = map[string]string{"password": "hunter2hunter2", "token": "/auth/token/new"} // keep
	_ = map[string]string{"token": "/auth/token/new"} // lower: value is a path
	_ = []string{"/auth/token/new"} // keep
	tokenX = password // keep
	if tokenURL == "https://example.com/oauth/token" { // lower: value is a URL
		return "hunter2hunter2" == cfg.Password // keep
	}
	return passwd != "/auth/token/new" // lower: value is a path
}
`

func TestACredentialFindingRanksLowerWhereItsValueShowsItIsNone(t *testing.T) {
	dir := goTree(t, map[string]string{"main.go": ratedStatements})
	var lines []int
	want := map[int]string{}
	for i, line := range strings.Split(ratedStatements, "\n") {
		_, note, ok := strings.Cut(line, " // ")
		if !ok {
			continue
		}
		lines = append(lines, i+1)
		want[i+1], _ = strings.CutPrefix(note, "lower: ")
	}
	rep := credentialReport("main.go", gosecCredentialMessage, lines...)
	rateCredentialValues(&rep, dir)
	for _, r := range rep.Results {
		line := r.Location.StartLine
		if want[line] == "keep" {
			if r.Rating != nil || r.Severity("") != sarif.SeverityHigh {
				t.Errorf("line %d: rated %+v, want it kept at high", line, r.Rating)
			}
			continue
		}
		if r.Rating == nil || r.Rating.Detail != want[line] || r.Severity("") != sarif.SeverityMedium {
			t.Errorf("line %d: rating %+v, severity %s, want medium with %q", line, r.Rating, r.Severity(""), want[line])
		}
		if r.Level != sarif.LevelError {
			t.Errorf("line %d: level %s, want the one gosec wrote", line, r.Level)
		}
	}
}

// Nothing is lowered where the file does not answer, or where gosec knew the value for a key.
func TestACredentialFindingKeepsItsRankWhereTheFileDoesNotAnswer(t *testing.T) {
	const source = "package a\n\nconst tokenPath = \"/settings/security/token\"\n"
	dir := goTree(t, map[string]string{"main.go": source, "broken.go": source + "func {"})
	if err := os.WriteFile(filepath.Join(filepath.Dir(dir), "outside.go"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	scored := credentialReport("main.go", gosecCredentialMessage, 3)
	scored.Results[0].HasScore, scored.Results[0].Score = true, 9.8
	other := credentialReport("main.go", gosecCredentialMessage, 3)
	other.Results[0].RuleID = "G304"
	for name, rep := range map[string]sarif.Report{
		"another line":       credentialReport("main.go", gosecCredentialMessage, 1),
		"a known key format": credentialReport("main.go", gosecCredentialMessage+": Slack Token", 3),
		"a missing file":     credentialReport("missing.go", gosecCredentialMessage, 3),
		"a broken file":      credentialReport("broken.go", gosecCredentialMessage, 3),
		"outside the tree":   credentialReport("../outside.go", gosecCredentialMessage, 3),
		"a scored result":    scored,
		"another rule":       other,
	} {
		rateCredentialValues(&rep, dir)
		if rep.Results[0].Rating != nil {
			t.Errorf("%s: rated %+v, want no rating", name, rep.Results[0].Rating)
		}
	}
	rep := credentialReport("main.go", gosecCredentialMessage, 3)
	rateCredentialValues(&rep, "")
	if rep.Results[0].Rating != nil {
		t.Error("a report with no tree to read was rated")
	}
	rateCredentialValues(&rep, dir)
	if rep.Results[0].Rating == nil {
		t.Error("the control case was not rated, so the cases above prove nothing")
	}
}

// Each module's findings are rated from that module's files.
func TestParseGosecRatesCredentialValuesPerModule(t *testing.T) {
	dir := goTree(t, map[string]string{
		"a/go.mod":  "module a\n\ngo 1.24\n",
		"a/main.go": "package a\n\nconst tokenPath = \"/settings/security/token\"\n",
		"b/go.mod":  "module b\n\ngo 1.24\n",
		"b/main.go": "package b\n\nconst tokenPath = \"hunter2hunter2\"\n",
	})
	doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gosec","rules":[{"id":"G101","properties":{"tags":["security","HIGH"]}}]}},` +
		`"results":[{"ruleId":"G101","level":"error","message":{"text":` + strconv.Quote(gosecCredentialMessage) + `},"locations":[{"physicalLocation":` +
		`{"artifactLocation":{"uri":"main.go"},"region":{"startLine":3}}}]}]}]}`
	rep, err := parseGosec([]byte(doc+"\n"+doc), dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]sarif.Severity{}
	for _, r := range rep.Results {
		got[r.Location.URI] = r.Severity("")
	}
	if len(got) != 2 || got["a/main.go"] != sarif.SeverityMedium || got["b/main.go"] != sarif.SeverityHigh {
		t.Errorf("severities = %v, want a/main.go medium and b/main.go high", got)
	}
}

func credentialReport(uri, message string, lines ...int) sarif.Report {
	rep := sarif.Report{Tool: "gosec"}
	for _, line := range lines {
		rep.Results = append(rep.Results, sarif.Result{
			RuleID: "G101", Level: sarif.LevelError, Message: message,
			Location: sarif.Location{URI: uri, StartLine: line},
		})
	}
	return rep
}

// goTree writes files under a directory of its own and returns it.
func goTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "tree")
	for name, body := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}
