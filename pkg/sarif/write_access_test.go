package sarif

import (
	"reflect"
	"testing"
)

// TestWriteAccessSurvivesTheFile is the round trip for what Draugr read in a shell-injection
// finding's workflow. A report read back by `draugr diff` or rendered again from results.sarif names
// the values that held the finding at P4, or why it kept its band, from here and nowhere else.
func TestWriteAccessSurvivesTheFile(t *testing.T) {
	t.Parallel()
	at := func(line int, w *WriteAccess) Result {
		return Result{RuleID: "run-shell-injection", Level: LevelError, Message: "shell injection",
			Location: Location{URI: ".github/workflows/release.yml", StartLine: line}, WriteAccess: w}
	}
	lowered := at(13, &WriteAccess{Values: []string{"github.event_name", "inputs.version"}})
	lowered.Aside = AsideWriteAccess
	kept := at(20, &WriteAccess{NotLowered: "the step inserts github.head_ref"})
	in := Report{Results: []Result{lowered, kept, at(30, nil)}}
	data, err := in.MarshalSARIF()
	if err != nil {
		t.Fatal(err)
	}
	out, err := FromSARIF(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Results) != 3 {
		t.Fatalf("read back %d results, wrote 3", len(out.Results))
	}
	for i, r := range out.Results {
		if !reflect.DeepEqual(r.WriteAccess, in.Results[i].WriteAccess) || r.Aside != in.Results[i].Aside {
			t.Errorf("result %d read back as %+v, aside %q; wrote %+v, aside %q", i, r.WriteAccess, r.Aside,
				in.Results[i].WriteAccess, in.Results[i].Aside)
		}
	}
}
