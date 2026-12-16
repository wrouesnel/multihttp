package multihttp

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testPKI holds file paths of a server CA and certificate, a client CA with a
// client certificate it signed, and a client certificate from an unrelated CA.
type testPKI struct {
	dir string

	serverCA   *x509.Certificate
	serverCert string
	serverKey  string

	clientCA        string
	clientCert      tls.Certificate
	wrongClientCert tls.Certificate
}

type issuer struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

var serial int64

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func newCA(t *testing.T, name string) issuer {
	t.Helper()
	key := newKey(t)
	serial++
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return issuer{cert: cert, key: key}
}

func (ca issuer) issue(t *testing.T, name string, usage x509.ExtKeyUsage) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key := newKey(t)
	serial++
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func writePEM(t *testing.T, path, blockType string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeKey(t *testing.T, path string, key *ecdsa.PrivateKey) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, path, "PRIVATE KEY", der)
}

func clientTLSCert(cert *x509.Certificate, key *ecdsa.PrivateKey) tls.Certificate {
	return tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key, Leaf: cert}
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	// "c++" checks that '+' in file paths survives query parsing.
	dir := filepath.Join(t.TempDir(), "c++ dir")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := &testPKI{dir: dir}

	serverCA := newCA(t, "server CA")
	p.serverCA = serverCA.cert
	cert, key := serverCA.issue(t, "server", x509.ExtKeyUsageServerAuth)
	p.serverCert = filepath.Join(dir, "server.crt")
	p.serverKey = filepath.Join(dir, "server.key")
	writePEM(t, p.serverCert, "CERTIFICATE", cert.Raw)
	writeKey(t, p.serverKey, key)

	clientCA := newCA(t, "client CA")
	p.clientCA = filepath.Join(dir, "client-ca.crt")
	writePEM(t, p.clientCA, "CERTIFICATE", clientCA.cert.Raw)
	p.clientCert = clientTLSCert(clientCA.issue(t, "client", x509.ExtKeyUsageClientAuth))

	wrongCA := newCA(t, "unrelated CA")
	p.wrongClientCert = clientTLSCert(wrongCA.issue(t, "intruder", x509.ExtKeyUsageClientAuth))

	return p
}

// tlsAddr returns a TLS address for host on the given scheme, with the server
// certificate and extra params appended.
func (p *testPKI) tlsAddr(scheme, host string, extra ...string) string {
	params := append([]string{"tlscert=" + p.serverCert, "tlskey=" + p.serverKey}, extra...)
	return scheme + "://" + host + "?" + strings.Join(params, "&")
}

func httpEcho(w http.ResponseWriter, _ *http.Request) {
	_, _ = io.WriteString(w, "ok")
}

// freeTCPAddr returns a loopback address with a port that was free a moment ago.
func freeTCPAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

// busyTCPAddr returns a loopback address that is in use for the rest of the test.
func busyTCPAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l.Addr().String()
}

// shortSocketPath returns a Unix socket path short enough for sun_path.
func shortSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "mh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "s.sock")
}

func mustListen(t *testing.T, addresses ...string) []net.Listener {
	t.Helper()
	listeners, _, err := Listen(addresses, http.HandlerFunc(httpEcho))
	if err != nil {
		t.Fatalf("Listen(%q): %v", addresses, err)
	}
	t.Cleanup(func() { CloseAndCleanUpListeners(listeners) })
	return listeners
}

func get(client *http.Client, url string) (string, error) {
	resp, err := client.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return string(body), err
}

func unixClient(path string, tlsConfig *tls.Config) *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", path)
			},
		},
	}
}

func (p *testPKI) tlsClient(clientCert *tls.Certificate) *http.Client {
	roots := x509.NewCertPool()
	roots.AddCert(p.serverCA)
	cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	if clientCert != nil {
		// Send the certificate whatever CAs the server says it accepts.
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return clientCert, nil
		}
	}
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
}

func TestParseAddressValid(t *testing.T) {
	p := newTestPKI(t)

	cases := []struct {
		addr     string
		network  string
		address  string
		tls      bool
		optional bool
		check    func(*testing.T, ListenAddressConfig)
	}{
		{addr: "unix:///tmp/test.socket", network: "unix", address: "/tmp/test.socket"},
		{addr: "unix:///tmp/odd%3Fname%23.sock", network: "unix", address: "/tmp/odd?name#.sock"},
		{addr: "tcp://0.0.0.0:8080", network: "tcp", address: "0.0.0.0:8080"},
		{addr: "tcp://0.0.0.0:8080/", network: "tcp", address: "0.0.0.0:8080"},
		{addr: "tcp://[::]:9115", network: "tcp", address: "[::]:9115"},
		{addr: "tcp://:8080", network: "tcp", address: ":8080"},
		{addr: "tcp://localhost:0?optional=true", network: "tcp", address: "localhost:0", optional: true},
		{addr: "tcp://localhost:80?optional=false", network: "tcp", address: "localhost:80"},
		{
			addr:    "tcp://localhost:80?readtimeout=1s&readheadertimeout=2s&writetimeout=3m&idletimeout=4h",
			network: "tcp", address: "localhost:80",
			check: func(t *testing.T, c ListenAddressConfig) {
				if c.ReadTimeout != time.Second || c.ReadHeaderTimeout != 2*time.Second ||
					c.WriteTimeout != 3*time.Minute || c.IdleTimeout != 4*time.Hour {
					t.Errorf("timeouts = %v %v %v %v", c.ReadTimeout, c.ReadHeaderTimeout, c.WriteTimeout, c.IdleTimeout)
				}
			},
		},
		{addr: p.tlsAddr("tcps", "0.0.0.0:443"), network: "tcp", address: "0.0.0.0:443", tls: true},
		{addr: p.tlsAddr("tcps", "0.0.0.0:443/"), network: "tcp", address: "0.0.0.0:443", tls: true},
		{addr: p.tlsAddr("unixs", "/tmp/s.sock"), network: "unix", address: "/tmp/s.sock", tls: true},
		{
			addr:    p.tlsAddr("tcps", "0.0.0.0:443", "tlsclientca="+p.clientCA, "optional=true"),
			network: "tcp", address: "0.0.0.0:443", tls: true, optional: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.addr, func(t *testing.T) {
			c, err := ParseAddress(tc.addr)
			if err != nil {
				t.Fatal(err)
			}
			if c.NetworkType != tc.network || c.Address != tc.address {
				t.Errorf("got %s %q, want %s %q", c.NetworkType, c.Address, tc.network, tc.address)
			}
			if (c.TLSConfig != nil) != tc.tls {
				t.Errorf("TLSConfig = %v, want TLS %v", c.TLSConfig, tc.tls)
			}
			if c.TLSConfig != nil && c.TLSConfig.MinVersion != tls.VersionTLS12 {
				t.Errorf("MinVersion = %x, want TLS 1.2", c.TLSConfig.MinVersion)
			}
			if c.TLSConfig != nil && strings.Join(c.TLSConfig.NextProtos, ",") != "http/1.1" {
				t.Errorf("NextProtos = %v, want http/1.1", c.TLSConfig.NextProtos)
			}
			if c.Optional != tc.optional {
				t.Errorf("Optional = %v, want %v", c.Optional, tc.optional)
			}
			if tc.check != nil {
				tc.check(t, c)
			}
		})
	}
}

func TestParseAddressInvalid(t *testing.T) {
	p := newTestPKI(t)
	emptyCA := filepath.Join(p.dir, "empty.crt")
	if err := os.WriteFile(emptyCA, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		addr string
		want error
	}{
		{"fake://0.0.0.0:8080", ErrUnknownListenScheme},
		{"0.0.0.0:8080", ErrBadParameters},
		{"/tmp/x.sock", ErrUnknownListenScheme},
		{"tcp://%zz", ErrBadParameters},
		// Unix paths: host, relative, opaque, empty, directory, fragment.
		{"unix://tmp/x.sock", ErrBadParameters},
		{"unix://relative.sock", ErrBadParameters},
		{"unix:relative.sock", ErrBadParameters},
		{"unix://", ErrBadParameters},
		{"unix:///", ErrBadParameters},
		{"unix:///tmp/", ErrBadParameters},
		{"unix:///tmp/a#b.sock", ErrBadParameters},
		{"unix:///tmp/a?b.sock", ErrBadParameters},
		{"unix:/abs.sock", ErrBadParameters},
		{"unix:///tmp/nul%00x.sock", ErrBadParameters},
		// TCP host:port.
		{"tcp://", ErrBadParameters},
		{"tcp://localhost", ErrBadParameters},
		{"tcp://localhost:", ErrBadParameters},
		{"tcp://localhost:99999", ErrBadParameters},
		{"tcp://localhost:http", ErrBadParameters},
		{"tcp://localhost:-1", ErrBadParameters},
		{"tcp://localhost:80/path", ErrBadParameters},
		{"tcp://user@localhost:80", ErrBadParameters},
		{"tcp://localhost:80?", ErrBadParameters},
		// Query strictness.
		{"tcp://localhost:80?bogus=1", ErrBadParameters},
		{"tcp://localhost:80?optional", ErrBadParameters},
		{"tcp://localhost:80?optional=", ErrBadParameters},
		{"tcp://localhost:80?optional=maybe", ErrBadParameters},
		{"tcp://localhost:80?optional=1", ErrBadParameters},
		{"tcp://localhost:80?optional=TRUE", ErrBadParameters},
		{"tcp://localhost:80?optional=true&optional=true", ErrBadParameters},
		{"tcp://localhost:80?optional=true&&optional=false", ErrBadParameters},
		{"tcp://localhost:80?readtimeout=10", ErrBadParameters},
		{"tcp://localhost:80?readtimeout=-1s", ErrBadParameters},
		{"tcp://localhost:80?idletimeout=%zz", ErrBadParameters},
		{"tcp://localhost:80?%zz=1", ErrBadParameters},
		// TLS params on non-TLS schemes.
		{"tcp://localhost:80?tlscert=" + p.serverCert + "&tlskey=" + p.serverKey, ErrBadParameters},
		{"unix:///tmp/s.sock?tlsclientca=" + p.clientCA, ErrBadParameters},
		// TLS configuration.
		{"tcps://localhost:443", ErrErrorMissingTLSParameters},
		{"tcps://localhost:443?tlscert=" + p.serverCert, ErrErrorMissingTLSParameters},
		{"tcps://localhost:443?tlscert=/nonexistent&tlskey=/nonexistent", ErrErrorLoadingCertificate},
		{p.tlsAddr("tcps", "localhost:443", "tlsclientCA="+p.clientCA), ErrBadParameters},
		{p.tlsAddr("tcps", "localhost:443", "tlsclientca=/nonexistent"), ErrErrorLoadingClientCACertificate},
		// An empty CA must not quietly mean "no client authentication".
		{p.tlsAddr("tcps", "localhost:443", "tlsclientca="), ErrBadParameters},
		{p.tlsAddr("tcps", "localhost:443", "tlsclientca="+emptyCA), ErrErrorLoadingClientCACertificate},
		{p.tlsAddr("tcps", "localhost:443", "tlsclientcert=bogus"), ErrInvalidClientCertParam},
		{p.tlsAddr("tcps", "localhost:443", "tlsclientcert=bogus"), ErrBadParameters},
		{p.tlsAddr("tcps", "localhost:443", "tlsclientcert=verifyifgiven"), ErrBadParameters},
		{p.tlsAddr("tcps", "localhost:443", "tlsclientcert=requireandverify"), ErrBadParameters},
		// A CA with a non-verifying mode would be advertised but never checked.
		{p.tlsAddr("tcps", "localhost:443", "tlsclientca="+p.clientCA, "tlsclientcert=none"), ErrBadParameters},
		{p.tlsAddr("tcps", "localhost:443", "tlsclientca="+p.clientCA, "tlsclientcert=request"), ErrBadParameters},
		{p.tlsAddr("tcps", "localhost:443", "tlsclientca="+p.clientCA, "tlsclientcert=require"), ErrBadParameters},
	}

	for _, tc := range cases {
		t.Run(tc.addr, func(t *testing.T) {
			_, err := ParseAddress(tc.addr)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestParseAddressClientCertModes(t *testing.T) {
	p := newTestPKI(t)
	ca := "tlsclientca=" + p.clientCA

	cases := []struct {
		params []string
		want   tls.ClientAuthType
	}{
		{nil, tls.NoClientCert},
		{[]string{"tlsclientcert=none"}, tls.NoClientCert},
		{[]string{"tlsclientcert=request"}, tls.RequestClientCert},
		{[]string{"tlsclientcert=require"}, tls.RequireAnyClientCert},
		{[]string{ca}, tls.RequireAndVerifyClientCert},
		{[]string{ca, "tlsclientcert=verifyifgiven"}, tls.VerifyClientCertIfGiven},
		{[]string{ca, "tlsclientcert=requireandverify"}, tls.RequireAndVerifyClientCert},
	}

	for _, tc := range cases {
		t.Run(strings.Join(tc.params, "&"), func(t *testing.T) {
			c, err := ParseAddress(p.tlsAddr("tcps", "localhost:443", tc.params...))
			if err != nil {
				t.Fatal(err)
			}
			if c.TLSConfig.ClientAuth != tc.want {
				t.Errorf("ClientAuth = %v, want %v", c.TLSConfig.ClientAuth, tc.want)
			}
			if (c.TLSConfig.ClientCAs != nil) != (len(tc.params) > 0 && tc.params[0] == ca) {
				t.Errorf("ClientCAs = %v", c.TLSConfig.ClientCAs)
			}
		})
	}
}

func TestListenTCP(t *testing.T) {
	addr := freeTCPAddr(t)
	mustListen(t, "tcp://"+addr)

	body, err := get(&http.Client{Timeout: 5 * time.Second}, "http://"+addr)
	if err != nil || body != "ok" {
		t.Fatalf("got %q, %v", body, err)
	}
}

func TestListenUnix(t *testing.T) {
	path := shortSocketPath(t)
	listeners := mustListen(t, "unix://"+path)

	body, err := get(unixClient(path, nil), "http://unix/")
	if err != nil || body != "ok" {
		t.Fatalf("got %q, %v", body, err)
	}

	CloseAndCleanUpListeners(listeners)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("socket file still exists after cleanup: %v", err)
	}
}

func TestListenUnixS(t *testing.T) {
	p := newTestPKI(t)
	path := shortSocketPath(t)
	mustListen(t, p.tlsAddr("unixs", path))

	roots := x509.NewCertPool()
	roots.AddCert(p.serverCA)
	client := unixClient(path, &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12})
	body, err := get(client, "https://unix/")
	if err != nil || body != "ok" {
		t.Fatalf("got %q, %v", body, err)
	}

	// The socket really is TLS: plain HTTP must not get a response.
	if body, err := get(unixClient(path, nil), "http://unix/"); err == nil && body == "ok" {
		t.Fatal("plain HTTP request to a unixs listener was served")
	}
}

// TestCleanupLeavesReplacementSocket checks that cleaning up an old listener
// doesn't delete a socket another listener has since bound at the same path.
func TestCleanupLeavesReplacementSocket(t *testing.T) {
	path := shortSocketPath(t)
	oldListeners, _, err := ListenFunc([]string{"unix://" + path}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = oldListeners[0].Close()

	replacement, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Close()

	CloseAndCleanUpListeners(oldListeners)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("replacement socket was removed: %v", err)
	}
}

// TestCleanupOpenListenerLeavesReplacementSocket is the usual restart race:
// a new process removes the old socket file and binds its own while the old
// listener is still open, then the old process shuts down.
func TestCleanupOpenListenerLeavesReplacementSocket(t *testing.T) {
	p := newTestPKI(t)
	for _, scheme := range []string{"unix", "unixs"} {
		t.Run(scheme, func(t *testing.T) {
			path := shortSocketPath(t)
			addr := "unix://" + path
			if scheme == "unixs" {
				addr = p.tlsAddr("unixs", path)
			}
			oldListeners, _, err := ListenFunc([]string{addr}, nil)
			if err != nil {
				t.Fatal(err)
			}

			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			replacement, err := net.Listen("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			defer replacement.Close()

			CloseAndCleanUpListeners(oldListeners)
			if _, err := os.Stat(path); err != nil {
				t.Fatalf("replacement socket was removed: %v", err)
			}
			// Closing twice is harmless and still leaves it alone.
			_ = oldListeners[0].Close()
			if _, err := os.Stat(path); err != nil {
				t.Fatalf("replacement socket was removed: %v", err)
			}
		})
	}
}

func TestListenUnixSRemovesSocket(t *testing.T) {
	p := newTestPKI(t)
	path := shortSocketPath(t)
	listeners := mustListen(t, p.tlsAddr("unixs", path))
	CloseAndCleanUpListeners(listeners)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("socket file still exists after cleanup: %v", err)
	}
}

// TestListenTCPSClientCerts checks every client certificate mode end to end,
// with no client certificate, a valid one, and one from an unrelated CA.
func TestListenTCPSClientCerts(t *testing.T) {
	p := newTestPKI(t)
	ca := "tlsclientca=" + p.clientCA

	type outcome struct{ noCert, goodCert, wrongCert bool }
	cases := []struct {
		name   string
		params []string
		want   outcome
	}{
		{"default", nil, outcome{true, true, true}},
		{"none", []string{"tlsclientcert=none"}, outcome{true, true, true}},
		{"request", []string{"tlsclientcert=request"}, outcome{true, true, true}},
		{"require", []string{"tlsclientcert=require"}, outcome{false, true, true}},
		{"ca default", []string{ca}, outcome{false, true, false}},
		{"verifyifgiven", []string{ca, "tlsclientcert=verifyifgiven"}, outcome{true, true, false}},
		{"requireandverify", []string{ca, "tlsclientcert=requireandverify"}, outcome{false, true, false}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := freeTCPAddr(t)
			mustListen(t, p.tlsAddr("tcps", addr, tc.params...))
			url := "https://" + addr

			for _, client := range []struct {
				name string
				cert *tls.Certificate
				want bool
			}{
				{"no cert", nil, tc.want.noCert},
				{"good cert", &p.clientCert, tc.want.goodCert},
				{"wrong-CA cert", &p.wrongClientCert, tc.want.wrongCert},
			} {
				body, err := get(p.tlsClient(client.cert), url)
				if ok := err == nil && body == "ok"; ok != client.want {
					t.Errorf("%s: accepted = %v (err %v), want %v", client.name, ok, err, client.want)
				}
			}
		})
	}
}

// waitForClose reports whether the server closes conn within limit.
func waitForClose(conn net.Conn, limit time.Duration) bool {
	_ = conn.SetReadDeadline(time.Now().Add(limit))
	_, err := bufio.NewReader(conn).ReadByte()
	var netErr net.Error
	return !errors.As(err, &netErr) || !netErr.Timeout()
}

func TestListenTimeouts(t *testing.T) {
	t.Run("readheadertimeout closes a stalled request", func(t *testing.T) {
		addr := freeTCPAddr(t)
		mustListen(t, "tcp://"+addr+"?readheadertimeout=100ms")
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\n")
		if !waitForClose(conn, 5*time.Second) {
			t.Fatal("server kept a stalled request open past readheadertimeout")
		}
	})

	t.Run("no timeout by default", func(t *testing.T) {
		addr := freeTCPAddr(t)
		mustListen(t, "tcp://"+addr)
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\n")
		if waitForClose(conn, 500*time.Millisecond) {
			t.Fatal("server closed a stalled request with no timeout configured")
		}
	})

	t.Run("every timeout reaches the http.Server", func(t *testing.T) {
		c, err := ParseAddress("tcp://localhost:80?readtimeout=1s&readheadertimeout=2s&writetimeout=3s&idletimeout=4s")
		if err != nil {
			t.Fatal(err)
		}
		srv := newHTTPServer(&c, http.HandlerFunc(httpEcho))
		if srv.ReadTimeout != time.Second || srv.ReadHeaderTimeout != 2*time.Second ||
			srv.WriteTimeout != 3*time.Second || srv.IdleTimeout != 4*time.Second || srv.Handler == nil {
			t.Fatalf("server = %+v", srv)
		}
		c, _ = ParseAddress("tcp://localhost:80")
		srv = newHTTPServer(&c, nil)
		if srv.ReadTimeout != 0 || srv.ReadHeaderTimeout != 0 || srv.WriteTimeout != 0 || srv.IdleTimeout != 0 {
			t.Fatalf("default server has timeouts: %+v", srv)
		}
	})

	t.Run("ListenFunc rejects HTTP timeouts", func(t *testing.T) {
		_, _, err := ListenFunc([]string{"tcp://" + freeTCPAddr(t) + "?idletimeout=1s"}, nil)
		if !errors.Is(err, ErrBadParameters) {
			t.Fatalf("err = %v, want ErrBadParameters", err)
		}
	})
}

func TestListenErrorChannel(t *testing.T) {
	addr := freeTCPAddr(t)
	listeners, errCh, err := Listen([]string{"tcp://" + addr}, http.HandlerFunc(httpEcho))
	if err != nil {
		t.Fatal(err)
	}
	// Buffered for every listener, so serving goroutines can exit even if
	// the caller never reads the channel.
	if cap(errCh) != 1 {
		t.Fatalf("cap(errCh) = %d, want 1", cap(errCh))
	}
	_ = listeners[0].Close()

	select {
	case le := <-errCh:
		if le.Listener != listeners[0] || le.Error == nil {
			t.Fatalf("got ListenerError{%v, %v}", le.Listener, le.Error)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no ListenerError after the listener was closed")
	}
}

func TestListenFunc(t *testing.T) {
	addrs := []string{"tcp://" + freeTCPAddr(t), "tcp://" + freeTCPAddr(t)}
	failure := errors.New("listenFunc failed")
	called := make(chan net.Listener, len(addrs))

	listeners, errCh, err := ListenFunc(addrs, func(l net.Listener) error {
		called <- l
		if l.Addr().String() == strings.TrimPrefix(addrs[0], "tcp://") {
			return failure
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer CloseAndCleanUpListeners(listeners)

	if len(listeners) != 2 {
		t.Fatalf("got %d listeners, want 2", len(listeners))
	}
	for range addrs {
		select {
		case <-called:
		case <-time.After(5 * time.Second):
			t.Fatal("listenFunc not called for every listener")
		}
	}

	select {
	case le := <-errCh:
		if le.Listener != listeners[0] || !errors.Is(le.Error, failure) {
			t.Fatalf("got ListenerError{%v, %v}", le.Listener, le.Error)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no ListenerError for a listenFunc that failed")
	}
	select {
	case le := <-errCh:
		t.Fatalf("unexpected ListenerError for a nil return: %v", le.Error)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestListenFuncNil(t *testing.T) {
	addr := freeTCPAddr(t)
	listeners, _, err := ListenFunc([]string{"tcp://" + addr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer CloseAndCleanUpListeners(listeners)
	if len(listeners) != 1 || listeners[0].Addr().String() != addr {
		t.Fatalf("got %v", listeners)
	}
}

func assertClosed(t *testing.T, addr string) {
	t.Helper()
	// Nothing may be listening: the port can be bound again.
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("%s is still in use: %v", addr, err)
	}
	_ = l.Close()
}

func TestListenRequiredFailureClosesAll(t *testing.T) {
	first := freeTCPAddr(t)
	busy := busyTCPAddr(t)
	listeners, errCh, err := Listen([]string{"tcp://" + first, "tcp://" + busy}, http.HandlerFunc(httpEcho))

	var addrErr *AddressError
	if !errors.As(err, &addrErr) || addrErr.Address != "tcp://"+busy {
		t.Fatalf("err = %v, want an AddressError for %s", err, busy)
	}
	if listeners != nil {
		t.Fatalf("got listeners %v, want nil", listeners)
	}
	assertClosed(t, first)
	select {
	case le := <-errCh:
		t.Fatalf("unexpected ListenerError: %v", le.Error)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestListenParseFailureBindsNothing(t *testing.T) {
	first := freeTCPAddr(t)
	_, _, err := Listen([]string{"tcp://" + first, "tcp://localhost:80?bogus=1"}, http.HandlerFunc(httpEcho))
	if !errors.Is(err, ErrBadParameters) {
		t.Fatalf("err = %v, want ErrBadParameters", err)
	}
	assertClosed(t, first)
}

func TestListenOptionalFailureSkipped(t *testing.T) {
	good := freeTCPAddr(t)
	busy := "tcp://" + busyTCPAddr(t) + "?optional=true"

	listeners, _, skipped, err := ListenWithSkipped([]string{"tcp://" + good, busy}, http.HandlerFunc(httpEcho))
	if err != nil {
		t.Fatal(err)
	}
	defer CloseAndCleanUpListeners(listeners)

	if len(listeners) != 1 || listeners[0].Addr().String() != good {
		t.Fatalf("got listeners %v, want just %s", listeners, good)
	}
	if len(skipped) != 1 || skipped[0].Address != busy || skipped[0].Err == nil {
		t.Fatalf("got skipped %v, want %s", skipped, busy)
	}
	if body, err := get(&http.Client{Timeout: 5 * time.Second}, "http://"+good); err != nil || body != "ok" {
		t.Fatalf("got %q, %v", body, err)
	}
}

func TestListenAllOptionalFail(t *testing.T) {
	busy := "tcp://" + busyTCPAddr(t) + "?optional=true"
	listeners, _, err := Listen([]string{busy}, http.HandlerFunc(httpEcho))

	var addrErr *AddressError
	if !errors.Is(err, ErrNoListeners) || !errors.As(err, &addrErr) || addrErr.Address != busy {
		t.Fatalf("err = %v, want ErrNoListeners wrapping an AddressError for %s", err, busy)
	}
	if listeners != nil {
		t.Fatalf("got listeners %v, want nil", listeners)
	}
}

func TestListenNoAddresses(t *testing.T) {
	listeners, _, err := Listen(nil, http.HandlerFunc(httpEcho))
	if !errors.Is(err, ErrNoListeners) || listeners != nil {
		t.Fatalf("got %v, %v; want ErrNoListeners", listeners, err)
	}
}

func TestAddressErrorMessage(t *testing.T) {
	err := &AddressError{Address: "tcp://x", Err: ErrBadParameters}
	if got := err.Error(); got != fmt.Sprintf("listen address %q: %v", "tcp://x", ErrBadParameters) {
		t.Fatalf("Error() = %q", got)
	}
}

// TestUnixListenerSocketGoneBeforeWrap covers a socket file removed before
// the listener could record it: Close must then leave the path alone.
func TestUnixListenerSocketGoneBeforeWrap(t *testing.T) {
	path := shortSocketPath(t)
	ul, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	l := newUnixListener(ul, path)

	// Something else now owns the path.
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("unrelated file at the socket path was removed: %v", err)
	}
}

func TestClientCertParamEnum(t *testing.T) {
	names := ClientCertParamNames()
	values := ClientCertParamValues()
	if len(names) != 5 || len(values) != 5 {
		t.Fatalf("names %v, values %v", names, values)
	}
	for i, v := range values {
		if !v.IsValid() || v.String() != names[i] {
			t.Errorf("value %q: IsValid %v, name %q", v, v.IsValid(), names[i])
		}

		text, err := v.MarshalText()
		if err != nil || string(text) != names[i] {
			t.Errorf("MarshalText(%q) = %q, %v", v, text, err)
		}

		var parsed ClientCertParam
		if err := parsed.UnmarshalText(text); err != nil || parsed != v {
			t.Errorf("UnmarshalText(%q) = %q, %v", text, parsed, err)
		}

		appended, err := v.AppendText([]byte("x="))
		if err != nil || string(appended) != "x="+names[i] {
			t.Errorf("AppendText(%q) = %q, %v", v, appended, err)
		}
	}

	if ClientCertParam("bogus").IsValid() {
		t.Error("bogus is valid")
	}
	parsed := ClientCertParamRequire
	if err := parsed.UnmarshalText([]byte("bogus")); !errors.Is(err, ErrInvalidClientCertParam) || parsed != ClientCertParamRequire {
		t.Errorf("UnmarshalText(bogus) = %q, %v", parsed, err)
	}
}
