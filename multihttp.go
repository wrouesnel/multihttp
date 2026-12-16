// Package multihttp starts listeners on multiple addresses at once, each given
// as a URL: plain or TLS, over TCP or Unix sockets, with per-listener
// certificates, client certificate verification, HTTP timeouts and a choice
// of whether the listener must start. See the README for the address format.
//
//go:generate go tool -modfile=tools/go.mod go-enum --marshal --names --values
package multihttp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	certParam       string = "tlscert"
	keyParam        string = "tlskey"
	caCertParam     string = "tlsclientca"
	clientCertParam string = "tlsclientcert"

	optionalParam          string = "optional"
	readTimeoutParam       string = "readtimeout"
	readHeaderTimeoutParam string = "readheadertimeout"
	writeTimeoutParam      string = "writetimeout"
	idleTimeoutParam       string = "idletimeout"

	networkUnix string = "unix"
	networkTCP  string = "tcp"

	// tcpKeepAlivePeriod is the keep-alive period of accepted TCP connections.
	tcpKeepAlivePeriod = 3 * time.Minute
)

// tlsParams are the query parameters only TLS schemes (tcps, unixs) accept.
var tlsParams = map[string]bool{
	certParam:       true,
	keyParam:        true,
	caCertParam:     true,
	clientCertParam: true,
}

// commonParams are the query parameters every scheme accepts.
var commonParams = map[string]bool{
	optionalParam:          true,
	readTimeoutParam:       true,
	readHeaderTimeoutParam: true,
	writeTimeoutParam:      true,
	idleTimeoutParam:       true,
}

// ClientCertParam sets the disposition of the listener towards client certificates.
// ENUM(
// none,  // Do not request a client certificate
// request,  // Request a client certificate but do not verify
// require, // Require a client certificate to be sent but do not verify
// verifyifgiven,  // Verify any client certificate which is sent
// requireandverify,  // Require a valid client certificate
// )
type ClientCertParam string

// Errors returned by ParseAddress and Listen. Match them with errors.Is.
var (
	ErrErrorLoadingCertificate         = errors.New("could not load TLS certificate")
	ErrErrorMissingTLSParameters       = errors.New("TLS modes require tlscert and tlskey params")
	ErrErrorLoadingClientCACertificate = errors.New("error loading client CA certificate")
	ErrUnknownListenScheme             = errors.New("unknown listen scheme")
	ErrBadParameters                   = errors.New("an invalid parameter was specified")
	ErrNoListeners                     = errors.New("no listener could be started")
)

// ListenAddressConfig is the parsed form of a multihttp address.
type ListenAddressConfig struct {
	// NetworkType is the type of socket connection
	NetworkType string
	// Address is either the IP or socket path.
	Address string
	// TLS config is the TLS parameters passed as part of the URL.
	TLSConfig *tls.Config
	// Optional is set by optional=true: failing to listen on this address
	// does not fail Listen. It does not excuse an invalid address.
	Optional bool
	// ReadTimeout, ReadHeaderTimeout, WriteTimeout and IdleTimeout are the
	// http.Server timeouts set by the readtimeout, readheadertimeout,
	// writetimeout and idletimeout params. Zero, the default, means no
	// timeout. Only Listen uses them; ListenFunc rejects addresses that set
	// them.
	ReadTimeout       time.Duration
	ReadHeaderTimeout time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
}

func (c *ListenAddressConfig) hasHTTPTimeouts() bool {
	return c.ReadTimeout != 0 || c.ReadHeaderTimeout != 0 || c.WriteTimeout != 0 || c.IdleTimeout != 0
}

// ListenerError is sent on Listen's error channel when a listener stops serving.
// It pairs the listener with the error it stopped with.
type ListenerError struct {
	Listener net.Listener
	Error    error
}

// AddressError reports an address that could not be parsed or listened on.
// Every error from Listen is or wraps one, except ErrNoListeners for an empty
// address list: use errors.As to get it, and errors.Is to match the Err*
// values it wraps.
type AddressError struct {
	Address string
	Err     error
}

func (e *AddressError) Error() string {
	return fmt.Sprintf("listen address %q: %v", e.Address, e.Err)
}

func (e *AddressError) Unwrap() error {
	return e.Err
}

func badParam(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrBadParameters, fmt.Sprintf(format, args...))
}

// parseQuery parses a raw query strictly: every part must be key=value with a
// non-empty value, and no key may repeat. Unlike url.ParseQuery, '+' is kept
// as-is so file paths containing it work; percent-escapes are decoded.
func parseQuery(rawQuery string) (map[string]string, error) {
	params := map[string]string{}
	if rawQuery == "" {
		return params, nil
	}

	for _, part := range strings.Split(rawQuery, "&") {
		rawKey, rawValue, ok := strings.Cut(part, "=")
		if !ok || rawKey == "" {
			return nil, badParam("query part %q is not key=value", part)
		}

		key, err := url.PathUnescape(rawKey)
		if err != nil {
			return nil, badParam("query key %q: %v", rawKey, err)
		}

		value, err := url.PathUnescape(rawValue)
		if err != nil {
			return nil, badParam("%s: %v", key, err)
		}

		if value == "" {
			return nil, badParam("%s has an empty value", key)
		}

		if _, dup := params[key]; dup {
			return nil, badParam("%s is given more than once", key)
		}

		params[key] = value
	}

	return params, nil
}

func parseDurationParam(params map[string]string, key string) (time.Duration, error) {
	value, ok := params[key]
	if !ok {
		return 0, nil
	}

	d, err := time.ParseDuration(value)
	if err != nil || d < 0 {
		return 0, badParam("%s=%s is not a non-negative duration such as 30s", key, value)
	}

	return d, nil
}

// ParseAddress parses the given address string into an expanded configuration
// struct. It is normally used by the Listen function. Parsing is strict:
// unknown or repeated params, TLS params on non-TLS schemes, and malformed
// hosts or paths are errors rather than being ignored.
func ParseAddress(address string) (ListenAddressConfig, error) {
	retAddr := ListenAddressConfig{}

	// A fragment would silently truncate a Unix socket path.
	if strings.Contains(address, "#") {
		return retAddr, badParam("'#' is not allowed; escape it as %%23")
	}

	urlp, err := url.Parse(address)
	if err != nil {
		return retAddr, fmt.Errorf("%w: %w", ErrBadParameters, err)
	}

	var isTLS bool

	switch urlp.Scheme {
	case networkTCP, networkUnix:
	case "tcps", "unixs":
		isTLS = true
	default:
		return retAddr, fmt.Errorf("%w: %q", ErrUnknownListenScheme, urlp.Scheme)
	}

	network := strings.TrimSuffix(urlp.Scheme, "s")

	// Also rejects opaque forms such as unix:relative.sock and unix:/abs.sock.
	if !strings.HasPrefix(address, urlp.Scheme+"://") {
		return retAddr, badParam("address must be written %s://...", urlp.Scheme)
	}

	if urlp.User != nil {
		return retAddr, badParam("user info is not allowed")
	}

	if urlp.ForceQuery {
		return retAddr, badParam("empty query")
	}

	switch network {
	case networkTCP:
		_, port, splitErr := net.SplitHostPort(urlp.Host)
		if splitErr != nil || port == "" {
			return retAddr, badParam("%s addresses need host:port, e.g. %s://0.0.0.0:8080 or %s://[::]:8080",
				urlp.Scheme, urlp.Scheme, urlp.Scheme)
		}

		if _, portErr := strconv.ParseUint(port, 10, 16); portErr != nil {
			return retAddr, badParam("port %q is not a number from 0 to 65535", port)
		}

		if urlp.Path != "" && urlp.Path != "/" {
			return retAddr, badParam("%s addresses take no path", urlp.Scheme)
		}

		retAddr.Address = urlp.Host
	case networkUnix:
		if urlp.Host != "" {
			return retAddr, badParam("%s addresses take an absolute path with an empty host, e.g. %s:///run/app.sock",
				urlp.Scheme, urlp.Scheme)
		}

		if urlp.Path == "" || strings.HasSuffix(urlp.Path, "/") {
			return retAddr, badParam("%s addresses need a socket file path", urlp.Scheme)
		}

		if strings.ContainsRune(urlp.Path, 0) {
			return retAddr, badParam("socket path contains a NUL byte")
		}

		retAddr.Address = urlp.Path
	}

	retAddr.NetworkType = network

	params, err := parseQuery(urlp.RawQuery)
	if err != nil {
		return retAddr, err
	}

	keys := make([]string, 0, len(params))
	for key := range params {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	for _, key := range keys {
		switch {
		case commonParams[key]:
		case tlsParams[key]:
			if !isTLS {
				return retAddr, badParam("%s is only valid with %ss, not %s", key, network, urlp.Scheme)
			}
		default:
			return retAddr, badParam("unknown param %q", key)
		}
	}

	switch value := params[optionalParam]; value {
	case "", "false":
	case "true":
		retAddr.Optional = true
	default:
		return retAddr, badParam("%s=%s is not true or false", optionalParam, value)
	}

	for _, timeout := range []struct {
		key   string
		field *time.Duration
	}{
		{readTimeoutParam, &retAddr.ReadTimeout},
		{readHeaderTimeoutParam, &retAddr.ReadHeaderTimeout},
		{writeTimeoutParam, &retAddr.WriteTimeout},
		{idleTimeoutParam, &retAddr.IdleTimeout},
	} {
		if *timeout.field, err = parseDurationParam(params, timeout.key); err != nil {
			return retAddr, err
		}
	}

	if !isTLS {
		return retAddr, nil
	}

	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	}

	// Get certificate and key path.
	certPath := params[certParam]
	keyPath := params[keyParam]
	if certPath == "" || keyPath == "" {
		return retAddr, ErrErrorMissingTLSParameters
	}

	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return retAddr, fmt.Errorf("%w: %w", ErrErrorLoadingCertificate, err)
	}
	tlsConfig.Certificates = []tls.Certificate{cert}

	// Optional: client verification path
	caCertPath := params[caCertParam]
	if caCertPath != "" {
		// Require acceptable clientCAs to be explicitly specified.
		caCerts, caerr := os.ReadFile(caCertPath)
		if caerr != nil {
			return retAddr, fmt.Errorf("%w: %w", ErrErrorLoadingClientCACertificate, caerr)
		}

		caCertPool := x509.NewCertPool()
		if !caCertPool.AppendCertsFromPEM(caCerts) {
			return retAddr, fmt.Errorf("%w: no PEM certificates found in %s",
				ErrErrorLoadingClientCACertificate, caCertPath)
		}

		tlsConfig.ClientCAs = caCertPool
	}

	// Select type of client certificate handling
	clientCertMode := ClientCertParamNone
	if caCertPath != "" {
		clientCertMode = ClientCertParamRequireandverify
	}

	if value, ok := params[clientCertParam]; ok {
		clientCertMode, err = ParseClientCertParam(value)
		if err != nil {
			return retAddr, fmt.Errorf("%w: %v: %w", ErrBadParameters, clientCertParam, err)
		}
	}

	verifies := clientCertMode == ClientCertParamVerifyifgiven || clientCertMode == ClientCertParamRequireandverify
	switch {
	case verifies && caCertPath == "":
		// Verifying without a client CA would fall back to the system roots,
		// accepting any publicly issued certificate.
		return retAddr, badParam("%v=%v requires %v", clientCertParam, clientCertMode, caCertParam)
	case !verifies && caCertPath != "":
		// The CA would only be advertised to clients, never checked: a
		// certificate from any CA would be accepted.
		return retAddr, badParam("%v=%v does not verify client certificates, so %v would be ignored; "+
			"use verifyifgiven or requireandverify", clientCertParam, clientCertMode, caCertParam)
	}

	switch clientCertMode {
	case ClientCertParamNone:
		tlsConfig.ClientAuth = tls.NoClientCert
	case ClientCertParamRequest:
		tlsConfig.ClientAuth = tls.RequestClientCert
	case ClientCertParamRequire:
		tlsConfig.ClientAuth = tls.RequireAnyClientCert
	case ClientCertParamVerifyifgiven:
		tlsConfig.ClientAuth = tls.VerifyClientCertIfGiven
	case ClientCertParamRequireandverify:
		tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
	}

	retAddr.TLSConfig = tlsConfig

	return retAddr, nil
}

// unixListener removes its socket file on Close only if the file at that path
// is still the one it created. net.UnixListener would remove whatever is
// there, including a socket another process has since bound at the path.
type unixListener struct {
	*net.UnixListener
	path      string
	info      os.FileInfo
	closeOnce sync.Once
	closeErr  error
}

func newUnixListener(listener *net.UnixListener, path string) *unixListener {
	listener.SetUnlinkOnClose(false)
	info, _ := os.Lstat(path) // nil if it can't be stat'd: the file is then left alone.
	return &unixListener{UnixListener: listener, path: path, info: info}
}

func (l *unixListener) Close() error {
	l.closeOnce.Do(func() {
		l.closeErr = l.UnixListener.Close()
		if l.info == nil {
			return
		}
		if current, err := os.Lstat(l.path); err == nil && os.SameFile(current, l.info) {
			_ = os.Remove(l.path)
		}
	})
	return l.closeErr
}

// CloseAndCleanUpListeners closes a list of listeners. Errors are ignored: it
// is for shutdown. Closing a Unix socket listener created by this package
// removes its socket file, but only if it is still the socket the listener
// created: a socket another process has since bound at the path is left alone.
func CloseAndCleanUpListeners(listeners []net.Listener) {
	for _, listener := range listeners {
		_ = listener.Close()
	}
}

// Listen is a non-blocking function to serve handler over HTTP on multiple
// sockets, using each address's HTTP timeouts. It returns the listeners it
// created, and a channel on which a listener that stops serving sends a
// ListenerError. The channel is never closed.
//
// Every address is parsed before any is listened on. If an address is
// invalid, or a listener without optional=true cannot be created, Listen
// closes the listeners it already created and returns nil listeners and an
// *AddressError; no handler has run by then. Optional addresses that fail to
// listen are skipped (ListenWithSkipped reports them). If no listener at all
// is created, including when addresses is empty, Listen fails with an error
// matching ErrNoListeners.
func Listen(
	addresses []string,
	handler http.Handler,
) ([]net.Listener, <-chan *ListenerError, error) {
	listeners, errCh, _, err := ListenWithSkipped(addresses, handler)
	return listeners, errCh, err
}

// ListenWithSkipped is Listen, but also returns an *AddressError for each
// optional address that failed to listen.
func ListenWithSkipped(
	addresses []string,
	handler http.Handler,
) ([]net.Listener, <-chan *ListenerError, []*AddressError, error) {
	return listen(addresses, true, func(config *ListenAddressConfig, listener net.Listener) error {
		return newHTTPServer(config, handler).Serve(listener)
	})
}

func newHTTPServer(config *ListenAddressConfig, handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadTimeout:       config.ReadTimeout,
		ReadHeaderTimeout: config.ReadHeaderTimeout,
		WriteTimeout:      config.WriteTimeout,
		IdleTimeout:       config.IdleTimeout,
	}
}

// ListenFunc is a non-blocking function to listen on multiple sockets, running
// listenFunc on each listener in its own goroutine. When listenFunc returns an
// error, a ListenerError is sent on the returned channel, which is never
// closed. A nil listenFunc only creates the listeners. Failures are handled as
// in Listen. Addresses that set HTTP timeouts are rejected with
// ErrBadParameters, since listenFunc does its own serving.
func ListenFunc(
	addresses []string,
	listenFunc func(listener net.Listener) error,
) ([]net.Listener, <-chan *ListenerError, error) {
	listeners, errCh, _, err := ListenFuncWithSkipped(addresses, listenFunc)
	return listeners, errCh, err
}

// ListenFuncWithSkipped is ListenFunc, but also returns an *AddressError for
// each optional address that failed to listen.
func ListenFuncWithSkipped(
	addresses []string,
	listenFunc func(listener net.Listener) error,
) ([]net.Listener, <-chan *ListenerError, []*AddressError, error) {
	var serve func(*ListenAddressConfig, net.Listener) error
	if listenFunc != nil {
		serve = func(_ *ListenAddressConfig, listener net.Listener) error {
			return listenFunc(listener)
		}
	}

	return listen(addresses, false, serve)
}

func listen(
	addresses []string,
	httpServer bool,
	serve func(config *ListenAddressConfig, listener net.Listener) error,
) ([]net.Listener, <-chan *ListenerError, []*AddressError, error) {
	// Master error channel - all errors are propagated here. Length is set to
	// listener length so go routines will clean up even if the channel is
	// ignored.
	errCh := make(chan *ListenerError, len(addresses))

	configs := make([]ListenAddressConfig, len(addresses))
	for i, address := range addresses {
		config, err := ParseAddress(address)
		if err == nil && !httpServer && config.hasHTTPTimeouts() {
			err = badParam("HTTP timeouts apply only to Listen, not ListenFunc")
		}

		if err != nil {
			return nil, errCh, nil, &AddressError{Address: address, Err: err}
		}

		configs[i] = config
	}

	var (
		listeners      []net.Listener
		listenerConfig []*ListenAddressConfig
		skipped        []*AddressError
	)

	for i := range configs {
		config := &configs[i]

		// Accepted TCP connections get keep-alives (TLS ones included);
		// the setting doesn't apply to Unix sockets.
		listenConfig := net.ListenConfig{KeepAlive: tcpKeepAlivePeriod}
		listener, err := listenConfig.Listen(context.Background(), config.NetworkType, config.Address)
		if err != nil {
			addrErr := &AddressError{Address: addresses[i], Err: err}
			if config.Optional {
				skipped = append(skipped, addrErr)
				continue
			}

			CloseAndCleanUpListeners(listeners)

			return nil, errCh, skipped, addrErr
		}

		if ul, ok := listener.(*net.UnixListener); ok {
			listener = newUnixListener(ul, config.Address)
		}

		if config.TLSConfig != nil {
			listener = tls.NewListener(listener, config.TLSConfig)
		}

		listeners = append(listeners, listener)
		listenerConfig = append(listenerConfig, config)
	}

	if len(listeners) == 0 {
		if len(skipped) == 0 {
			return nil, errCh, nil, fmt.Errorf("%w: no addresses given", ErrNoListeners)
		}
		return nil, errCh, skipped, fmt.Errorf("%w: %w", ErrNoListeners, skipped[0])
	}

	// Allow specifying a nil handler if the user just wants the listeners.
	if serve != nil {
		for i, listener := range listeners {
			go func(config *ListenAddressConfig, listener net.Listener) {
				if err := serve(config, listener); err != nil {
					// Return the listener and the error it returned.
					errCh <- &ListenerError{
						Listener: listener,
						Error:    err,
					}
				}
			}(listenerConfig[i], listener)
		}
	}

	return listeners, errCh, skipped, nil
}
