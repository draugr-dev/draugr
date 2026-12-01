package tools

import (
	"os"
	"testing"
	"time"
)

// TestMain clears DRAUGR_HOME, so a test that isolates Draugr's directory by setting HOME reads the
// temporary home it set rather than a directory the developer's shell exported. A test about the
// variable sets it itself. It also takes the wait out of a download's retries, keeping their
// count, so a test whose server refuses does not sleep through the backoff.
func TestMain(m *testing.M) {
	_ = os.Unsetenv("DRAUGR_HOME")
	downloadBackoff = make([]time.Duration, len(downloadBackoff))
	os.Exit(m.Run())
}
