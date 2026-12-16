package sealed

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// freeUDP returns a loopback UDP address nothing is listening on.
func freeUDP(t *testing.T) string {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := c.LocalAddr().String()
	_ = c.Close()
	return addr
}

func TestRecordLookupsWritesEveryNameAndAnswersThatItDoesNotExist(t *testing.T) {
	addr := freeUDP(t)
	log := filepath.Join(t.TempDir(), "lookups.log")
	stop, err := RecordLookups(addr, log)
	if err != nil {
		t.Fatal(err)
	}
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", addr)
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = r.LookupHost(ctx, "tuf-repo-cdn.sigstore.dev")
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
		t.Fatalf("lookup = %v, want a name that does not exist", err)
	}
	if _, err := r.LookupHost(ctx, "semgrep.dev"); err == nil {
		t.Fatal("a second lookup was answered with an address")
	}
	stop()

	got, err := ReadLookups(log)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"A tuf-repo-cdn.sigstore.dev.", "AAAA tuf-repo-cdn.sigstore.dev.", "A semgrep.dev."} {
		if !slices.Contains(got, want) {
			t.Errorf("the log lacks %q:\n%s", want, strings.Join(got, "\n"))
		}
	}
}

func TestRecordLookupsKeepsGoingPastAnUnreadableQuery(t *testing.T) {
	addr := freeUDP(t)
	log := filepath.Join(t.TempDir(), "lookups.log")
	stop, err := RecordLookups(addr, log)
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(query(0x1234, "example.org", 16)); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	reply := make([]byte, 512)
	n, err := c.Read(reply)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	stop()

	if id := binary.BigEndian.Uint16(reply[:2]); id != 0x1234 || reply[3]&0x0f != 3 || n != len(query(0, "example.org", 16)) {
		t.Errorf("reply = %x, want the query's ID with NXDOMAIN and no records", reply[:n])
	}
	got, _ := ReadLookups(log)
	if len(got) != 2 || !strings.HasPrefix(got[0], "unreadable query:") || got[1] != "TXT example.org." {
		t.Errorf("log = %q", got)
	}
}

// query builds a DNS query for name with record type qtype and recursion desired.
func query(id uint16, name string, qtype uint16) []byte {
	msg := binary.BigEndian.AppendUint16(nil, id)
	msg = append(msg, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0)
	for l := range strings.SplitSeq(name, ".") {
		msg = append(msg, byte(len(l))) // #nosec G115 -- the test's own names, every label under 64 bytes
		msg = append(msg, l...)
	}
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	return append(msg, 0, 1)
}

func TestParseQuestionRefusesWhatIsNotAQuestion(t *testing.T) {
	ok := query(1, "a.example", 1)
	noQuestion := slices.Clone(ok)
	noQuestion[5] = 0
	compressed := append(slices.Clone(ok[:12]), 0xc0, 0x0c, 0, 1, 0, 1)
	for name, msg := range map[string][]byte{
		"short":      {0, 1},
		"none":       noQuestion,
		"unended":    ok[:14],
		"long label": append(slices.Clone(ok[:12]), 9, 'a'),
		"compressed": compressed,
		"no type":    ok[:len(ok)-3],
	} {
		if _, err := parseQuestion(msg); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	if q, err := parseQuestion(query(1, "x.example", 99)); err != nil || q.kind() != "TYPE99" {
		t.Errorf("unknown type = %+v, %v", q, err)
	}
}

func TestRecordLookupsReportsWhatStopsIt(t *testing.T) {
	if _, err := RecordLookups("127.0.0.1:0", filepath.Join(t.TempDir(), "missing", "lookups.log")); err == nil {
		t.Error("a log in a missing directory was accepted")
	}
	busy, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()
	if _, err := RecordLookups(busy.LocalAddr().String(), filepath.Join(t.TempDir(), "lookups.log")); err == nil {
		t.Error("an address in use was accepted")
	}
}

func TestReadLookups(t *testing.T) {
	dir := t.TempDir()
	if got, err := ReadLookups(filepath.Join(dir, "none")); got != nil || err != nil {
		t.Errorf("missing log = %v, %v", got, err)
	}
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadLookups(empty); got != nil || err != nil {
		t.Errorf("empty log = %v, %v", got, err)
	}
	own := filepath.Join(dir, "own")
	if err := os.WriteFile(own, []byte("A sealed.\nAAAA sealed.\nA vuln.go.dev.\nA sealed.example.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadLookups(own); err != nil || !slices.Equal(got, []string{"A vuln.go.dev.", "A sealed.example."}) {
		t.Errorf("the container's own name was not left out, or more was: %q, %v", got, err)
	}
	if _, err := ReadLookups(dir); err == nil {
		t.Error("a directory read as a log")
	}
	if got := LookupLog("/w/requests.log"); got != "/w/lookups.log" {
		t.Errorf("LookupLog = %s", got)
	}
}
