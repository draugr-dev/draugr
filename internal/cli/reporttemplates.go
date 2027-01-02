package cli

import (
	"errors"
	"fmt"

	"github.com/draugr-dev/draugr/internal/preflight"
	"github.com/draugr-dev/draugr/pkg/report"
	"github.com/draugr-dev/draugr/pkg/saga"
)

// checkReportTemplates reads and parses each template the publishers render, and returns a check for
// each. The target is the report's place in the descriptor, with the template's file where it has one.
//
// `validate` does not ask, because it checks the descriptor and opens no file the descriptor names.
func checkReportTemplates(publishers []saga.PublisherConfig) []preflight.Check {
	var out []preflight.Check
	for i, p := range publishers {
		for j, r := range p.Reports {
			if r.Format != "template" {
				continue
			}
			c := preflight.Check{Kind: "template", Status: preflight.Passed, Detail: "parses"}
			c.Target = fmt.Sprintf("config.publishers[%d].reports[%d]", i, j)
			if r.TemplateFile != "" {
				c.Target += " (" + r.TemplateFile + ")"
			}
			if err := report.CheckTemplate(r); err != nil {
				c.Status, c.Detail = preflight.Failed, err.Error()
			}
			out = append(out, c)
		}
	}
	return out
}

// refuseBrokenTemplates is an error naming every template the publishers could not render.
func refuseBrokenTemplates(publishers []saga.PublisherConfig) error {
	var errs []error
	for _, c := range checkReportTemplates(publishers) {
		if c.Status == preflight.Failed {
			errs = append(errs, fmt.Errorf("template %s: %s", c.Target, c.Detail))
		}
	}
	return errors.Join(errs...)
}
