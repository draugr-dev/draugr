package scanners

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/draugr-dev/draugr/pkg/plugin"
)

// resetHandshake is the error a fetch returns when the server resets its TLS handshake, marked the
// way fetchHeadersWith marks it.
var resetHandshake = handshakeError{&url.Error{Op: "Get", URL: "https://example.test/", Err: errors.New("read tcp: connection reset by peer")}}

// answered is a fetch that reads a host serving one header.
func answered(context.Context, string, bool) (response, error) {
	return response{header: http.Header{"X-Content-Type-Options": {"nosniff"}}, statusCode: http.StatusOK}, nil
}

// A host whose first TLS handshake is reset is asked again with TLS capped at 1.2, and its headers
// are judged. Two hosts, so a retry decided once for the scanner rather than per host would show.
func TestHeadersRetryAResetHandshakeAtTLS12(t *testing.T) {
	t.Parallel()
	var capped int
	s := draugrHeadersScanner{
		info:  NewHTTPHeaders().Info(),
		fetch: func(context.Context, string, bool) (response, error) { return response{}, resetHandshake },
		fetchCapped: func(ctx context.Context, u string, b bool) (response, error) {
			capped++
			return answered(ctx, u, b)
		},
	}
	for _, u := range []string{"https://expired.example.test/", "https://revoked.example.test/"} {
		rep, err := s.Scan(context.Background(), plugin.HostTarget{URL: u, Type: "api"}, nil)
		if err != nil {
			t.Fatalf("Scan(%s) = %v, want the headers read on the second attempt", u, err)
		}
		if len(ruleIDs(rep)) == 0 {
			t.Errorf("Scan(%s) found nothing, want the headers judged", u)
		}
	}
	if capped != 2 {
		t.Errorf("%d capped fetches, want one per host", capped)
	}
}

// Only a failed handshake is tried again. A refused connection, a DNS failure or an HTTP error is an
// answer about the host, and a second attempt would only double the wait.
func TestHeadersDoNotRetryAFailureOutsideTheHandshake(t *testing.T) {
	t.Parallel()
	refused := &url.Error{Op: "Get", URL: "https://example.test/", Err: errors.New("dial tcp: connection refused")}
	s := draugrHeadersScanner{
		info:  NewHTTPHeaders().Info(),
		fetch: func(context.Context, string, bool) (response, error) { return response{}, refused },
		fetchCapped: func(context.Context, string, bool) (response, error) {
			t.Error("a refused connection was tried again")
			return response{}, nil
		},
	}
	if _, err := s.Scan(context.Background(), plugin.HostTarget{URL: "https://example.test/"}, nil); err == nil {
		t.Error("a refused connection should stay an error, not a pass")
	}
}

// When the second attempt fails too, the control ends in an error that holds both attempts' errors,
// the second named as the retry, since a timeout reads the same from either.
func TestHeadersReportTheSecondErrorWhenBothAttemptsFail(t *testing.T) {
	t.Parallel()
	s := draugrHeadersScanner{
		info:  NewHTTPHeaders().Info(),
		fetch: func(context.Context, string, bool) (response, error) { return response{}, resetHandshake },
		fetchCapped: func(context.Context, string, bool) (response, error) {
			return response{}, errors.New("tls: handshake failure at 1.2")
		},
	}
	_, err := s.Scan(context.Background(), plugin.HostTarget{URL: "https://example.test/"}, nil)
	if err == nil || !strings.Contains(err.Error(), "connection reset by peer; again at TLS 1.2: tls: handshake failure at 1.2") {
		t.Errorf("Scan = %v, want the first error, then the retry's", err)
	}
}

// The certificate fallback holds on the second attempt too: a host whose certificate the run
// reports, and whose handshake past that certificate was reset, is read capped and unverified.
func TestHeadersRetryPastACertificateAtTLS12(t *testing.T) {
	t.Parallel()
	var cappedUnverified int
	s := draugrHeadersScanner{
		info:            NewHTTPHeaders().Info(),
		fetch:           func(context.Context, string, bool) (response, error) { return response{}, expiredCertificate },
		fetchUnverified: func(context.Context, string, bool) (response, error) { return response{}, resetHandshake },
		fetchCapped:     func(context.Context, string, bool) (response, error) { return response{}, expiredCertificate },
		fetchCappedUnverified: func(ctx context.Context, u string, b bool) (response, error) {
			cappedUnverified++
			return answered(ctx, u, b)
		},
	}
	host := plugin.HostTarget{URL: "https://expired.example.test/", Type: "api", CertificateReported: true}
	if _, err := s.Scan(context.Background(), host, nil); err != nil {
		t.Fatalf("Scan = %v, want the headers read capped and unverified", err)
	}
	if cappedUnverified != 1 {
		t.Errorf("%d capped unverified fetches, want 1", cappedUnverified)
	}
}

// resetFirst is a listener that resets the first connection it accepts once the client's first
// handshake bytes arrive, so the reset lands inside the handshake rather than in the connect, and
// serves every later one.
type resetFirst struct {
	net.Listener
	once sync.Once
}

func (l *resetFirst) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		reset := false
		l.once.Do(func() { reset = true })
		if !reset {
			return c, nil
		}
		go func() {
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, _ = c.Read(make([]byte, 1)) // the ClientHello has started to arrive
			if tcp, ok := c.(*net.TCPConn); ok {
				_ = tcp.SetLinger(0) // close with a reset, not a graceful FIN
			}
			_ = c.Close()
		}()
	}
}

// A real handshake the server resets is marked as one, and the next request reaches the host.
func TestFetchHeadersMarksAResetHandshake(t *testing.T) {
	t.Parallel()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
	}))
	srv.Listener = &resetFirst{Listener: srv.Listener}
	srv.StartTLS()
	defer srv.Close()

	_, err := fetchHeadersWith(context.Background(), srv.Client(), srv.URL, false)
	if !handshakeFailed(err) {
		t.Fatalf("first fetch = %v, want it marked as a failed handshake", err)
	}
	resp, err := fetchHeadersWith(context.Background(), srv.Client(), srv.URL, false)
	if err != nil || resp.header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("second fetch = %v, %v, want the headers", resp.header, err)
	}
}

// A certificate the client rejects fails in the handshake too, but is not marked: it is the
// certificate fallback's to handle, and a second attempt would fail on the same certificate.
func TestFetchHeadersDoesNotMarkARejectedCertificate(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()

	_, err := httpFetchHeadersCapped(context.Background(), srv.URL, false)
	if err == nil || handshakeFailed(err) || !certificateRejected(err) {
		t.Errorf("fetch of a self-signed host = %v, want a rejected certificate, not a failed handshake", err)
	}
}

// The capped fetches offer nothing above TLS 1.2: a server that would take 1.3 is read at 1.2, and
// one that takes only 1.3 is not reached.
func TestCappedFetchesSpeakTLS12(t *testing.T) {
	t.Parallel()
	version := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Tls", tls.VersionName(r.TLS.Version))
	})
	srv := httptest.NewTLSServer(version)
	defer srv.Close()
	resp, err := httpFetchHeadersCappedUnverified(context.Background(), srv.URL, false)
	if err != nil || resp.header.Get("X-Tls") != "TLS 1.2" {
		t.Errorf("capped fetch = %q, %v, want TLS 1.2", resp.header.Get("X-Tls"), err)
	}

	only13 := httptest.NewUnstartedServer(version)
	only13.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	only13.StartTLS()
	defer only13.Close()
	if _, err := httpFetchHeadersCappedUnverified(context.Background(), only13.URL, false); err == nil {
		t.Error("a capped fetch reached a server that takes only TLS 1.3")
	}
}
