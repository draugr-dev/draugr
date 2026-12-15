package sarif

import (
	"reflect"
	"testing"
)

// A control that could not run is written as a scan-error notification and read back by control,
// so a reader of the file can tell it from a control that ran and found nothing.
func TestScanErrorsSurviveTheFile(t *testing.T) {
	data, err := Report{Tool: "draugr"}.MarshalSARIFWith(MarshalOptions{Notifications: []Notification{
		{Kind: ScanErrorKind, Level: LevelError, Message: "sast: run semgrep: signal: segmentation fault", Controls: []string{"sast"}},
		{Kind: ScanErrorKind, Level: LevelError, Message: "sast: second job failed", Controls: []string{"sast"}},
		{Kind: "unread-files", Level: LevelWarning, Message: "sca: 2 files", Controls: []string{"sca"}},
		{Kind: ScanErrorKind, Level: LevelError, LeftOut: 3, Message: "3 scan errors left out of this file"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := FromSARIF(data)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{"sast": {"run semgrep: signal: segmentation fault", "second job failed"}}
	if !reflect.DeepEqual(rep.ScanErrors, want) {
		t.Errorf("ScanErrors = %v, want %v", rep.ScanErrors, want)
	}

	clean, err := FromSARIF([]byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"draugr"}},"results":[]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if clean.ScanErrors != nil {
		t.Errorf("a run with no invocations read as having scan errors: %v", clean.ScanErrors)
	}
}

// Another tool's invocations, in a shape Draugr does not write, read as none rather than failing a
// file whose findings are fine.
func TestForeignInvocationsDoNotFailTheFile(t *testing.T) {
	for name, invocations := range map[string]string{
		"not an array":       `"later"`,
		"controls a string":  `[{"toolExecutionNotifications":[{"message":{"text":"x"},"properties":{"kind":"scan-error","controls":"sast"}}]}]`,
		"another tool's own": `[{"executionSuccessful":false,"exitCode":2}]`,
	} {
		t.Run(name, func(t *testing.T) {
			rep, err := FromSARIF([]byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"other"}},"invocations":` +
				invocations + `,"results":[{"ruleId":"R1","message":{"text":"m"}}]}]}`))
			if err != nil {
				t.Fatalf("the file should still read: %v", err)
			}
			if len(rep.Results) != 1 || rep.ScanErrors != nil {
				t.Errorf("results %d, scan errors %v; want the finding and no scan errors", len(rep.Results), rep.ScanErrors)
			}
		})
	}
}
