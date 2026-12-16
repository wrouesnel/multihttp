package multihttp

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/samber/lo"
	"github.com/wrouesnel/certutils"
	. "gopkg.in/check.v1"
	"resty.dev/v3"
)

// Hook up gocheck into the "go test" runner.
func Test(t *testing.T) { TestingT(t) }

type MultiHTTPSuite struct {
	cARootPath string
	cARootKey  string

	serverCertPath string
	serverKeyPath  string

	clientCARootPath string
	clientCARootKey  string

	clientCertPath string
	clientKeyPath  string
}

var _ = Suite(&MultiHTTPSuite{})

func (s *MultiHTTPSuite) SetUpSuite(c *C) {
	certsDir := c.MkDir()

	s.cARootPath = filepath.Join(certsDir, "ca.crt")
	s.cARootKey = filepath.Join(certsDir, "ca.key")
	s.clientCARootPath = filepath.Join(certsDir, "client-ca.crt")
	s.clientCARootKey = filepath.Join(certsDir, "client-ca.key")
	s.serverCertPath = filepath.Join(certsDir, "server.crt")
	s.serverKeyPath = filepath.Join(certsDir, "server.key")
	s.clientCertPath = filepath.Join(certsDir, "client.crt")
	s.clientKeyPath = filepath.Join(certsDir, "client.key")

	caCert, caKey := generateTestCA(c)
	lo.Must0(
		os.WriteFile(
			s.cARootPath,
			lo.Must(certutils.EncodeCertificates(caCert)),
			os.FileMode(0600),
		),
	)
	lo.Must0(
		os.WriteFile(
			s.cARootKey,
			lo.Must(certutils.EncodeKeys(caKey)),
			os.FileMode(0600),
		),
	)

	cert, key := generateServerCert(c, caCert, caKey)
	lo.Must0(
		os.WriteFile(
			s.serverCertPath,
			lo.Must(certutils.EncodeCertificates(cert)),
			os.FileMode(0600),
		),
	)
	lo.Must0(
		os.WriteFile(
			s.serverKeyPath,
			lo.Must(certutils.EncodeKeys(key)),
			os.FileMode(0600),
		),
	)

	clientCACert, clientCAKey := generateTestCA(c)
	lo.Must0(
		os.WriteFile(
			s.clientCARootPath,
			lo.Must(certutils.EncodeCertificates(clientCACert)),
			os.FileMode(0600),
		),
	)
	lo.Must0(
		os.WriteFile(
			s.clientCARootKey,
			lo.Must(certutils.EncodeKeys(clientCAKey)),
			os.FileMode(0600),
		),
	)

	clientCert, clientKey := generateClientCert(c, clientCACert, clientCAKey)
	lo.Must0(
		os.WriteFile(
			s.clientCertPath,
			lo.Must(certutils.EncodeCertificates(clientCert)),
			os.FileMode(0600),
		),
	)
	lo.Must0(
		os.WriteFile(
			s.clientKeyPath,
			lo.Must(certutils.EncodeKeys(clientKey)),
			os.FileMode(0600),
		),
	)
}

func (s *MultiHTTPSuite) TestParseAddress(c *C) {
	addrConfig, err := ParseAddress("unix:///tmp/test.socket")

	c.Assert(err, IsNil)
	c.Assert(addrConfig.NetworkType, Equals, "unix")
	c.Assert(addrConfig.Address, Equals, "/tmp/test.socket")

	addrConfig, err = ParseAddress("tcp://0.0.0.0:8080")

	c.Assert(err, IsNil)
	c.Assert(addrConfig.NetworkType, Equals, "tcp")
	c.Assert(addrConfig.Address, Equals, "0.0.0.0:8080")

	testAddr := fmt.Sprintf(
		"tcps://0.0.0.0:443/?tlscert=%s&tlskey=%s&tlsclientca=%s",
		s.serverCertPath,
		s.serverKeyPath,
		s.clientCARootPath,
	)

	addrConfig, err = ParseAddress(testAddr)
	c.Assert(err, IsNil)
	c.Assert(addrConfig.NetworkType, Equals, "tcp")
	c.Assert(addrConfig.Address, Equals, "0.0.0.0:443")
	c.Assert(addrConfig.TLSConfig, NotNil)

	addrConfig, err = ParseAddress("fake://0.0.0.0:8080")
	c.Assert(errors.Is(err, ErrUnknownListenScheme), Equals, true)
}

// TestParseAddressErrors checks that misconfigured TLS addresses fail with the
// matching sentinel error.
func (s *MultiHTTPSuite) TestParseAddressErrors(c *C) {
	emptyPEM := filepath.Join(c.MkDir(), "empty.crt")
	lo.Must0(os.WriteFile(emptyPEM, []byte("not a certificate\n"), os.FileMode(0600)))

	cases := []struct {
		name    string
		address string
		want    error
	}{
		{"no tls params", "tcps://127.0.0.1:0", ErrErrorMissingTLSParameters},
		{"no key", fmt.Sprintf("tcps://127.0.0.1:0/?tlscert=%s", s.serverCertPath), ErrErrorMissingTLSParameters},
		{
			"missing cert file",
			fmt.Sprintf("tcps://127.0.0.1:0/?tlscert=%s&tlskey=%s", "/nonexistent.crt", s.serverKeyPath),
			ErrErrorLoadingCertificate,
		},
		{
			"missing client ca file",
			fmt.Sprintf("tcps://127.0.0.1:0/?tlscert=%s&tlskey=%s&tlsclientca=/nonexistent.crt",
				s.serverCertPath, s.serverKeyPath),
			ErrErrorLoadingClientCACertificate,
		},
		{
			"client ca without certificates",
			fmt.Sprintf("tcps://127.0.0.1:0/?tlscert=%s&tlskey=%s&tlsclientca=%s",
				s.serverCertPath, s.serverKeyPath, emptyPEM),
			ErrErrorLoadingClientCACertificate,
		},
		{
			"invalid client cert mode",
			fmt.Sprintf("tcps://127.0.0.1:0/?tlscert=%s&tlskey=%s&tlsclientcert=sometimes",
				s.serverCertPath, s.serverKeyPath),
			ErrBadParameters,
		},
		{
			"requireandverify without client ca",
			fmt.Sprintf("tcps://127.0.0.1:0/?tlscert=%s&tlskey=%s&tlsclientcert=requireandverify",
				s.serverCertPath, s.serverKeyPath),
			ErrBadParameters,
		},
		{
			"verifyifgiven without client ca",
			fmt.Sprintf("tcps://127.0.0.1:0/?tlscert=%s&tlskey=%s&tlsclientcert=verifyifgiven",
				s.serverCertPath, s.serverKeyPath),
			ErrBadParameters,
		},
	}

	for _, tc := range cases {
		_, err := ParseAddress(tc.address)
		c.Assert(errors.Is(err, tc.want), Equals, true, Commentf("%s: got %v, want %v", tc.name, err, tc.want))
	}
}

// TestParseAddressClientCertModes checks each tlsclientcert mode maps to its tls.ClientAuthType.
func (s *MultiHTTPSuite) TestParseAddressClientCertModes(c *C) {
	cases := []struct {
		mode string
		ca   bool
		want tls.ClientAuthType
	}{
		{"", false, tls.NoClientCert},
		{"", true, tls.RequireAndVerifyClientCert},
		{"none", false, tls.NoClientCert},
		{"request", false, tls.RequestClientCert},
		{"require", false, tls.RequireAnyClientCert},
		{"verifyifgiven", true, tls.VerifyClientCertIfGiven},
		{"requireandverify", true, tls.RequireAndVerifyClientCert},
	}

	for _, tc := range cases {
		address := fmt.Sprintf("tcps://127.0.0.1:0/?tlscert=%s&tlskey=%s", s.serverCertPath, s.serverKeyPath)
		if tc.ca {
			address += "&tlsclientca=" + s.clientCARootPath
		}
		if tc.mode != "" {
			address += "&tlsclientcert=" + tc.mode
		}
		addrConfig, err := ParseAddress(address)
		c.Assert(err, IsNil, Commentf("mode %q", tc.mode))
		c.Assert(addrConfig.TLSConfig.ClientAuth, Equals, tc.want, Commentf("mode %q", tc.mode))
	}
}

func (s *MultiHTTPSuite) TestListenUnix(c *C) {
	testSocketPath := filepath.Join(c.MkDir(), "test.socket")

	listeners, _, err := Listen(
		[]string{fmt.Sprintf("unix://%s", testSocketPath)},
		http.NewServeMux(),
	)
	c.Assert(err, IsNil)

	for _, listener := range listeners {
		addr := listener.Addr()
		//fmt.Printf("%T : %v", addr, addr)
		switch addr.(type) {
		case *net.UnixAddr:
			_, serr := os.Stat(testSocketPath)
			c.Assert(os.IsNotExist(serr), Equals, false)
		}

	}

	CloseAndCleanUpListeners(listeners)
	// Check the listener socket was cleaned up
	_, err = os.Stat(testSocketPath)
	c.Assert(os.IsNotExist(err), Equals, true)
}

func (s *MultiHTTPSuite) TestListenTCP(c *C) {
	// Port 0: the kernel picks a free port, so the test can't collide with
	// a service already running on the machine.
	testSocketPath := "127.0.0.1:0"

	listeners, _, err := Listen(
		[]string{fmt.Sprintf("tcp://%s", testSocketPath)},
		http.NewServeMux(),
	)
	c.Assert(err, IsNil)

	for _, listener := range listeners {
		addr, ok := listener.Addr().(*net.TCPAddr)
		c.Assert(ok, Equals, true)
		c.Assert(addr.IP.String(), Equals, "127.0.0.1")
		c.Assert(addr.Port, Not(Equals), 0)
	}

	CloseAndCleanUpListeners(listeners)
}

func (s *MultiHTTPSuite) TestListenTCPS(c *C) {
	// Port 0: the kernel picks a free port, so the test can't collide with
	// a service already running on the machine.
	testSocketPath := "127.0.0.1:0"
	testAddr := fmt.Sprintf(
		"tcps://%s/?tlscert=%s&tlskey=%s&tlsclientca=%s",
		testSocketPath,
		s.serverCertPath,
		s.serverKeyPath,
		s.clientCARootPath,
	)

	listeners, _, err := Listen([]string{testAddr}, http.NewServeMux())
	c.Assert(err, IsNil)

	for _, listener := range listeners {
		addr, ok := listener.Addr().(*net.TCPAddr)
		c.Assert(ok, Equals, true)
		c.Assert(addr.IP.String(), Equals, "127.0.0.1")
		c.Assert(addr.Port, Not(Equals), 0)
	}

	CloseAndCleanUpListeners(listeners)
}

// TestListenTCPSWithClientCA starts a TLS listener with a client certificate and tests
// that requests can be made against it using a client certificate.
func (s *MultiHTTPSuite) TestListenTCPSWithClientCADefault(c *C) {
	testSocketPath := "127.0.0.1:0"

	testAddr := fmt.Sprintf(
		"tcps://%s/?tlscert=%s&tlskey=%s&tlsclientca=%s",
		testSocketPath,
		s.serverCertPath,
		s.serverKeyPath,
		s.clientCARootPath,
	)

	listeners, _, err := Listen([]string{testAddr}, http.HandlerFunc(httpEcho))
	c.Assert(err, IsNil)

	// Send an unauthenticated request to the server
	client := resty.New()
	client.SetRootCertificates(s.serverCertPath)

	// Test that we demand a client certificate
	defer client.Close()
	for _, listener := range listeners {
		testURL := fmt.Sprintf("https://%s", listener.Addr().String())
		_, err := client.R().
			SetTimeout(time.Second).
			Get(testURL)
		c.Assert(err, Not(IsNil))
		var urlErr *url.Error
		c.Assert(errors.As(err, &urlErr), Equals, true)
		// TLS 1.3 delivers the alert during the handshake or on the first read,
		// depending on timing, so match the alert rather than the whole message.
		c.Assert(strings.Contains(urlErr.Err.Error(), "remote error: tls: certificate required"), Equals, true,
			Commentf("unexpected error: %v", urlErr.Err))
	}

	// Add the client certificates
	client.SetCertificateFromFile(s.clientCertPath, s.clientKeyPath)
	for _, listener := range listeners {
		testURL := fmt.Sprintf("https://%s", listener.Addr().String())
		res, err := client.R().
			SetTimeout(time.Second).
			Get(testURL)
		c.Assert(err, IsNil)
		c.Assert(err, IsNil, Commentf("could not make request to test server: %v", testURL))
		c.Assert(res.String(), Equals, "OK")
	}

	CloseAndCleanUpListeners(listeners)
}

// TestListenTCPSWithOptionalClientCA starts a TLS listener requesting a client certificate
// but not validating anything.
func (s *MultiHTTPSuite) TestListenTCPSWithOptionalClientCert(c *C) {
	testSocketPath := "127.0.0.1:0"

	testAddr := fmt.Sprintf(
		"tcps://%s/?tlscert=%s&tlskey=%s&tlsclientcert=request",
		testSocketPath,
		s.serverCertPath,
		s.serverKeyPath,
	)

	listeners, _, err := Listen([]string{testAddr}, http.HandlerFunc(httpEcho))
	c.Assert(err, IsNil)

	// Send an unauthenticated request to the server
	client := resty.New()
	client.SetRootCertificates(s.serverCertPath)

	// Test that requests are accepted without a client cert
	defer client.Close()
	for _, listener := range listeners {
		testURL := fmt.Sprintf("https://%s", listener.Addr().String())
		res, err := client.R().
			SetTimeout(time.Second).
			Get(testURL)
		c.Assert(err, IsNil, Commentf("request without client cert failed: %v", testURL))
		c.Assert(res.String(), Equals, "OK")
	}

	// Test that requests are accepted with a client cert
	client.SetCertificateFromFile(s.clientCertPath, s.clientKeyPath)
	for _, listener := range listeners {
		testURL := fmt.Sprintf("https://%s", listener.Addr().String())
		res, err := client.R().
			SetTimeout(time.Second).
			Get(testURL)
		c.Assert(err, IsNil, Commentf("request with client cert failed: %v", testURL))
		c.Assert(res.String(), Equals, "OK")
	}

	CloseAndCleanUpListeners(listeners)
}

// TestListenTCPSWithOptionalClientCA starts a TLS listener requesting a client certificate
// but not validating anything.
func (s *MultiHTTPSuite) TestListenTCPSWithRequiredClientCert(c *C) {
	testSocketPath := "127.0.0.1:0"

	testAddr := fmt.Sprintf(
		"tcps://%s/?tlscert=%s&tlskey=%s&tlsclientcert=require",
		testSocketPath,
		s.serverCertPath,
		s.serverKeyPath,
	)

	listeners, _, err := Listen([]string{testAddr}, http.HandlerFunc(httpEcho))
	c.Assert(err, IsNil)

	// Send an unauthenticated request to the server
	client := resty.New()
	client.SetRootCertificates(s.serverCertPath)

	// Test that requests are accepted without a client cert
	defer client.Close()
	for _, listener := range listeners {
		testURL := fmt.Sprintf("https://%s", listener.Addr().String())
		_, err := client.R().
			SetTimeout(time.Second).
			Get(testURL)
		c.Assert(err, Not(IsNil))
		var urlErr *url.Error
		c.Assert(errors.As(err, &urlErr), Equals, true)
		// TLS 1.3 delivers the alert during the handshake or on the first read,
		// depending on timing, so match the alert rather than the whole message.
		c.Assert(strings.Contains(urlErr.Err.Error(), "remote error: tls: certificate required"), Equals, true,
			Commentf("unexpected error: %v", urlErr.Err))
	}

	// Test that requests are accepted with a client cert
	client.SetCertificateFromFile(s.clientCertPath, s.clientKeyPath)
	for _, listener := range listeners {
		testURL := fmt.Sprintf("https://%s", listener.Addr().String())
		res, err := client.R().
			SetTimeout(time.Second).
			Get(testURL)
		c.Assert(err, IsNil, Commentf("request with client cert failed: %v", testURL))
		c.Assert(res.String(), Equals, "OK")
	}

	CloseAndCleanUpListeners(listeners)
}

// Simple handler for testing purposes
func httpEcho(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("OK\n"))
}

// generateTestCA invents a test CA
func generateTestCA(c *C) (*x509.Certificate, any) {
	// Generate a CA certificate
	privKey := lo.Must(certutils.GeneratePrivateKey(certutils.PrivateKeyTypeEcp256))
	csr := lo.Must(certutils.GenerateCSR(pkix.Name{
		Country:            []string{"TEST"},
		Organization:       []string{"TEST_ORG"},
		OrganizationalUnit: []string{"TEST_OU"},
		CommonName:         c.TestName(),
	}, certutils.CSRParameters{
		KeyUsage: x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		IsCA:     true,
	}, privKey))

	cert := lo.Must(certutils.SignCertificate(csr, nil, privKey, certutils.SigningParameters{
		SerialNumber: time.Now().UnixNano(),
		NotBefore:    certutils.CertificateNotBefore(),
		NotAfter:     certutils.CACertificateNotAfter(0),
	}))

	return cert, privKey
}

// generateServerCert generates a client certificate
func generateServerCert(c *C, ca *x509.Certificate, cakey any) (*x509.Certificate, any) {
	privKey := lo.Must(certutils.GeneratePrivateKey(certutils.PrivateKeyTypeEcp256))
	csr := lo.Must(certutils.GenerateCSR(pkix.Name{
		Country:            []string{"TEST"},
		Organization:       []string{"TEST_ORG"},
		OrganizationalUnit: []string{"TEST_OU"},
		CommonName:         c.TestName(),
	}, certutils.CSRParameters{
		KeyUsage:    x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:        false,
	}, privKey, "127.0.0.1"))

	cert := lo.Must(certutils.SignCertificate(csr, ca, cakey, certutils.SigningParameters{
		SerialNumber: time.Now().UnixNano(),
		NotBefore:    certutils.CertificateNotBefore(),
		NotAfter:     certutils.CertificateNotAfter(0, ca),
	}))

	return cert, privKey
}

// generateClientCert generates a client certificate
func generateClientCert(c *C, ca *x509.Certificate, cakey any) (*x509.Certificate, any) {
	privKey := lo.Must(certutils.GeneratePrivateKey(certutils.PrivateKeyTypeEcp256))
	csr := lo.Must(certutils.GenerateCSR(pkix.Name{
		Country:            []string{"TEST"},
		Organization:       []string{"TEST_ORG"},
		OrganizationalUnit: []string{"TEST_OU"},
		CommonName:         c.TestName(),
	}, certutils.CSRParameters{
		KeyUsage:    x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		IsCA:        false,
	}, privKey, c.TestName()))

	cert := lo.Must(certutils.SignCertificate(csr, ca, cakey, certutils.SigningParameters{
		SerialNumber: time.Now().UnixNano(),
		NotBefore:    certutils.CertificateNotBefore(),
		NotAfter:     certutils.CertificateNotAfter(0, ca),
	}))

	return cert, privKey
}
