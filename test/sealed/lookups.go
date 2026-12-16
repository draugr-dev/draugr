package sealed

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// ResolverAddr is where the sealed container's resolver listens. The container is started with
// --dns 127.0.0.1, so every name a program inside looks up through the system resolver reaches it.
const ResolverAddr = "127.0.0.1:53"

// Hostname is the sealed container's name for itself. With no network, docker writes no line for
// it in /etc/hosts, so a program asking for its own host's address asks the resolver, and that
// lookup reaches nothing beyond the container. ReadLookups leaves it out.
const Hostname = "sealed"

// LookupLog is the file the resolver writes, beside the request log.
func LookupLog(requestLog string) string {
	return filepath.Join(filepath.Dir(requestLog), "lookups.log")
}

// RecordLookups answers DNS queries on addr over UDP, writing the type and name of each to
// logPath and answering every one as a name that does not exist. A sealed container has no network,
// so a lookup fails there either way; answering it keeps the failure as fast as it was and leaves a
// record of who asked for what. An offline scan should ask for no name at all: everything a sealed
// scenario scans is on the container's loopback, so a name looked up is a program reaching for a
// host it was never given.
//
// stop closes the listener and the log.
func RecordLookups(addr, logPath string) (stop func(), err error) {
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- the test's own log path
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		_ = log.Close()
		return nil, err
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			q, err := parseQuestion(buf[:n])
			if err != nil {
				_, _ = fmt.Fprintf(log, "unreadable query: %v\n", err)
				continue
			}
			_, _ = fmt.Fprintf(log, "%s %s\n", q.kind(), q.name)
			_, _ = conn.WriteTo(q.nameError(buf[:n]), from)
		}
	})
	return func() {
		_ = conn.Close()
		wg.Wait()
		_ = log.Close()
	}, nil
}

// ReadLookups returns the lines of the lookup log, or none when nothing was looked up.
func ReadLookups(path string) ([]string, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- under the test's work directory
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return nil, nil
	}
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		if _, name, ok := strings.Cut(line, " "); ok && name == Hostname+"." {
			continue
		}
		lines = append(lines, line)
	}
	return lines, nil
}

// question is the one question of a DNS query: the name asked for, its record type, and where the
// question section ends.
type question struct {
	name  string
	qtype uint16
	end   int
}

// recordTypes names the record types a resolver asks for; any other is written as its number.
var recordTypes = map[uint16]string{1: "A", 5: "CNAME", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}

func (q question) kind() string {
	if k, ok := recordTypes[q.qtype]; ok {
		return k
	}
	return fmt.Sprintf("TYPE%d", q.qtype)
}

// parseQuestion reads the first question of a DNS message (RFC 1035, section 4.1.2).
func parseQuestion(msg []byte) (question, error) {
	if len(msg) < 12 {
		return question{}, errors.New("shorter than a DNS header")
	}
	if binary.BigEndian.Uint16(msg[4:6]) == 0 {
		return question{}, errors.New("no question")
	}
	var labels []string
	i := 12
	for {
		if i >= len(msg) {
			return question{}, errors.New("name runs past the message")
		}
		n := int(msg[i])
		if n == 0 {
			i++
			break
		}
		if n&0xc0 != 0 {
			return question{}, errors.New("compressed name in a question")
		}
		if i+1+n > len(msg) {
			return question{}, errors.New("label runs past the message")
		}
		labels = append(labels, string(msg[i+1:i+1+n]))
		i += 1 + n
	}
	if i+4 > len(msg) {
		return question{}, errors.New("question has no type and class")
	}
	return question{name: strings.Join(labels, ".") + ".", qtype: binary.BigEndian.Uint16(msg[i : i+2]), end: i + 4}, nil
}

// nameError is the reply to query saying the name does not exist: the query's ID and question,
// with the response, recursion-available and NXDOMAIN bits set and no records.
func (q question) nameError(query []byte) []byte {
	reply := make([]byte, q.end)
	copy(reply, query[:q.end])
	flags := binary.BigEndian.Uint16(query[2:4])
	binary.BigEndian.PutUint16(reply[2:4], 0x8000|flags&0x0100|0x0080|3)
	binary.BigEndian.PutUint16(reply[4:6], 1)
	binary.BigEndian.PutUint16(reply[6:8], 0)
	binary.BigEndian.PutUint16(reply[8:10], 0)
	binary.BigEndian.PutUint16(reply[10:12], 0)
	return reply
}
