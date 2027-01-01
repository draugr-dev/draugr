package publish

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/report"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/skald"
)

// bandedData is a run with one finding worth stopping for and one that is not.
func bandedData() report.Data {
	return correlatedData(
		sarif.Result{RuleID: "URGENT-1", Message: "urgent", Level: sarif.LevelError, Priority: "P1", Tool: "trivy-fs",
			Location: sarif.Location{URI: "go.mod", StartLine: 3}},
		sarif.Result{RuleID: "LATER-1", Message: "later", Level: sarif.LevelNote, Priority: "P3", Tool: "trivy-fs",
			Location: sarif.Location{URI: "go.mod", StartLine: 4}},
	)
}

// A band on the sarif report narrows the upload, and the upload says so. Without the band inside it,
// a reader that treats a missing finding as a fixed one takes the narrowed document for a whole scan.
func TestAGithubPublishersBandNarrowsTheUpload(t *testing.T) {
	for _, c := range []struct {
		name, band string
		want       []string
	}{
		{"no band", "", []string{"URGENT-1", "LATER-1"}},
		{"P1", "P1", []string{"URGENT-1"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			fake := &fakeCodeScanning{t: t}
			ghEnv(t, startFake(t, fake))
			err := Run(context.Background(), []saga.PublisherConfig{
				{Kind: "github", Reports: []saga.ReportConfig{{Format: "sarif", MinPriority: c.band}}},
			}, bandedData())
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, r := range resultsOf(t, fake.uploaded) {
				got = append(got, r.RuleID)
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("uploaded %v, want %v", got, c.want)
			}
			if declared := strings.Contains(string(fake.uploaded), skald.MinPriorityProvenanceTool); declared != (c.band != "") {
				t.Errorf("the upload declares a band: %v, want %v", declared, c.band != "")
			}
		})
	}
}

// Every comment publisher posts the report its descriptor entry asks for, whichever platform it
// writes to: each picks its one body from the same list.
func TestACommentPublisherPostsTheReportItsEntryAsksFor(t *testing.T) {
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if strings.Contains(r.URL.Path, "/_apis/") {
				_, _ = w.Write([]byte(`{"value":[]}`))
				return
			}
			_, _ = w.Write([]byte(`[]`))
			return
		}
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":7}`))
	}))
	defer srv.Close()

	for kind, env := range map[string]func(*testing.T, string){
		"github-pr-comment": prEnv,
		"azure-pr-comment":  adoEnv,
		"gitlab-mr-comment": glEnv,
	} {
		for _, c := range []struct {
			name         string
			reports      []saga.ReportConfig
			holds, lacks []string
		}{
			{"nothing declared", nil, []string{"URGENT-1", "LATER-1"}, nil},
			{"a band", []saga.ReportConfig{{Format: "markdown", MinPriority: "P1"}}, []string{"URGENT-1"}, []string{"LATER-1"}},
			{"a template", []saga.ReportConfig{{Format: "template", Template: "line: {{.Verdict}}"}},
				[]string{"line: "}, []string{"URGENT-1", "LATER-1"}},
		} {
			t.Run(kind+"/"+c.name, func(t *testing.T) {
				body = ""
				env(t, srv.URL)
				if err := Run(context.Background(), []saga.PublisherConfig{{Kind: kind, Reports: c.reports}}, bandedData()); err != nil {
					t.Fatal(err)
				}
				// The start of the marker, because JSON escapes the angle bracket before it.
				if !strings.Contains(body, "draugr:") {
					t.Errorf("the comment lost its marker: %q", body)
				}
				for _, s := range c.holds {
					if !strings.Contains(body, s) {
						t.Errorf("the comment lacks %q:\n%s", s, body)
					}
				}
				for _, s := range c.lacks {
					if strings.Contains(body, s) {
						t.Errorf("the comment holds %q:\n%s", s, body)
					}
				}
			})
		}
	}
}

// A template that does not render fails the delivery. Posting the full report in its place would
// answer a request nobody made, under a marker the next run would edit.
func TestACommentWhoseTemplateFailsPostsNothing(t *testing.T) {
	posted := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posted = posted || r.Method != http.MethodGet
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()
	prEnv(t, srv.URL)
	err := Run(context.Background(), []saga.PublisherConfig{
		{Kind: "github-pr-comment", Reports: []saga.ReportConfig{{Format: "template", Template: "{{.NoSuchField}}"}}},
	}, bandedData())
	if err == nil || posted {
		t.Errorf("err = %v, posted = %v; want an error and no comment", err, posted)
	}
}

func TestWantedReports(t *testing.T) {
	narrowed := saga.ReportConfig{Format: "sarif", MinPriority: "P1"}
	html := saga.ReportConfig{Format: "html"}
	for _, c := range []struct {
		name string
		cfg  saga.PublisherConfig
		want []saga.ReportConfig
	}{
		{"what the kind renders, when nothing is declared", saga.PublisherConfig{Kind: "github"},
			[]saga.ReportConfig{{Format: "sarif"}}},
		{"an entry replaces its own format", saga.PublisherConfig{Kind: "github", Reports: []saga.ReportConfig{narrowed}},
			[]saga.ReportConfig{narrowed}},
		{"and leaves the kind's other one", saga.PublisherConfig{Kind: "draugr-api", Reports: []saga.ReportConfig{narrowed}},
			[]saga.ReportConfig{{Format: "json"}, narrowed}},
		{"another format is added", saga.PublisherConfig{Kind: "github", Reports: []saga.ReportConfig{html}},
			[]saga.ReportConfig{{Format: "sarif"}, html}},
		{"a file publisher has none of its own", saga.PublisherConfig{Kind: "file", Reports: []saga.ReportConfig{html}},
			[]saga.ReportConfig{html}},
	} {
		if got := wanted(c.cfg); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}
