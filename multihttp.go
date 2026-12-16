// Package multihttp starts listeners on multiple addresses at once, each given
// as a URL: plain or TLS, over TCP or Unix sockets, with per-listener
// certificates and client certificate verification.
//
//go:generate go tool go-enum --marshal --names --values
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
	"time"
)

const (
	certParam       string = "tlscert"
	keyParam        string = "tlskey"
	caCertParam     string = "tlsclientca"
	clientCertParam string = "tlsclientcert"

	networkUnix string = "unix"
	networkTCP  string = "tcp"

	// tcpKeepAlivePeriod is the keep-alive period of accepted TCP connections.
	tcpKeepAlivePeriod = 3 * time.Minute
)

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
)

// ListenAddressConfig is the parsed form of a multihttp address.
type ListenAddressConfig struct {
	// NetworkType is the type of socket connection
	NetworkType string
	// Address is either the IP or socket path.
	Address string
	// TLS config is the TLS parameters passed as part of the URL.
	TLSConfig *tls.Config
}

// ListenerError is sent on Listen's error channel when a listener stops serving.
type ListenerError struct {
	Listener net.Listener
	Err      error
}

// Unwrap returns the error the listener stopped with.
func (e ListenerError) Unwrap() error {
	return e.Err
}

// Error describes the listener and the error it stopped with.
func (e ListenerError) Error() string {
	return fmt.Sprintf("listener %s: %s", e.Listener.Addr().String(), e.Err.Error())
}

func getNetworkTypeAndAddressFromURL(u *url.URL) (string, string) {
	var networkType, address string

	switch u.Scheme {
	case networkTCP:
		networkType = u.Scheme
		address = u.Host
	case networkUnix:
		networkType = networkUnix
		address = u.Path
	}

	return networkType, address
}

// ParseAddress parses the given address string into an expanded configuration
// struct. It is normally used by the Listen function.
func ParseAddress(address string) (ListenAddressConfig, error) {
	retAddr := ListenAddressConfig{}

	urlp, err := url.Parse(address)
	if err != nil {
		return retAddr, err
	}

	switch urlp.Scheme {
	case networkTCP, networkUnix: // tcp
		retAddr.NetworkType, retAddr.Address = getNetworkTypeAndAddressFromURL(urlp)
	case "tcps", "unixs": // tcp with tls
		urlp.Scheme = urlp.Scheme[:len(urlp.Scheme)-1]
		retAddr.NetworkType, retAddr.Address = getNetworkTypeAndAddressFromURL(urlp)

		tlsConfig := new(tls.Config)
		tlsConfig.NextProtos = []string{"http/1.1"}

		queryParams := urlp.Query()

		// Get certificate and key path.
		certPath := queryParams.Get(certParam)
		keyPath := queryParams.Get(keyParam)
		if certPath == "" || keyPath == "" {
			return retAddr, ErrErrorMissingTLSParameters
		}

		tlsConfig.Certificates = make([]tls.Certificate, 1)
		tlsConfig.Certificates[0], err = tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return retAddr, fmt.Errorf("%w: %w", ErrErrorLoadingCertificate, err)
		}

		// Optional: client verification path
		caCertPath := queryParams.Get(caCertParam)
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
		clientCertHandling := queryParams.Get(clientCertParam)
		if clientCertHandling == "" {
			if caCertPath != "" {
				clientCertHandling = string(ClientCertParamRequireandverify)
			} else {
				clientCertHandling = string(ClientCertParamNone)
			}
		}
		clientCertMode := ClientCertParam(clientCertHandling)
		// Verifying without a client CA would fall back to the system roots,
		// accepting any publicly issued certificate.
		if (clientCertMode == ClientCertParamVerifyifgiven || clientCertMode == ClientCertParamRequireandverify) &&
			tlsConfig.ClientCAs == nil {
			return retAddr, fmt.Errorf("%w: %v=%v requires %v",
				ErrBadParameters, clientCertParam, clientCertHandling, caCertParam)
		}
		switch clientCertMode {
		case ClientCertParamNone:
		case ClientCertParamRequest:
			tlsConfig.ClientAuth = tls.RequestClientCert
		case ClientCertParamRequire:
			tlsConfig.ClientAuth = tls.RequireAnyClientCert
		case ClientCertParamVerifyifgiven:
			tlsConfig.ClientAuth = tls.VerifyClientCertIfGiven
		case ClientCertParamRequireandverify:
			tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
		default:
			return retAddr, fmt.Errorf("%w: %v=%v is invalid", ErrBadParameters, clientCertParam, clientCertHandling)
		}

		retAddr.TLSConfig = tlsConfig
	default:
		return retAddr, ErrUnknownListenScheme
	}

	return retAddr, nil
}

// CloseAndCleanUpListeners closes a list of listeners and deletes any Unix
// socket files they leave behind. Errors are ignored: it is for shutdown.
func CloseAndCleanUpListeners(listeners []net.Listener) {
	for _, listener := range listeners {
		_ = listener.Close()
		addr := listener.Addr()
		if _, ok := addr.(*net.UnixAddr); ok {
			_ = os.Remove(addr.String())
		}
	}
}

// Listen is a non-blocking function to serve handler over HTTP on multiple
// sockets. Returns a list of the created listener interfaces. Even in the case
// of errors, successfully listening interfaces are returned to allow for clean
// up. A listener that stops serving sends a ListenerError on the returned
// channel, which is never closed.
func Listen(
	addresses []string,
	handler http.Handler,
) ([]net.Listener, <-chan *ListenerError, error) {
	return ListenFunc(addresses, func(listener net.Listener) error {
		return http.Serve(listener, handler)
	})
}

// ListenFunc is a non-blocking function to listen on multiple sockets, running
// listenFunc on each listener in its own goroutine. Returns a list of the created
// listener interfaces. Even in the case of errors, successfully listening
// interfaces are returned to allow for clean up. When listenFunc returns an
// error, a ListenerError is sent on the returned channel, which is never closed.
// A nil listenFunc only creates the listeners.
func ListenFunc(
	addresses []string,
	listenFunc func(listener net.Listener) error,
) ([]net.Listener, <-chan *ListenerError, error) {
	var listeners []net.Listener

	// Master error channel - all errors are propagated here. Length is set to
	// listener length so go routines will clean up even if the channel is
	// ignored.
	errCh := make(chan *ListenerError, len(addresses))

	for _, address := range addresses {
		addressConfig, aerr := ParseAddress(address)
		if aerr != nil {
			return listeners, errCh, aerr
		}

		// Accepted TCP connections get keep-alives (TLS ones included);
		// the setting doesn't apply to Unix sockets.
		listenConfig := net.ListenConfig{KeepAlive: tcpKeepAlivePeriod}
		listener, lerr := listenConfig.Listen(context.Background(), addressConfig.NetworkType, addressConfig.Address)
		// Errored making listener?
		if lerr != nil {
			return listeners, errCh, lerr
		}

		// TLS connection?
		if addressConfig.TLSConfig != nil {
			listener = tls.NewListener(listener, addressConfig.TLSConfig)
		}

		// Append and start serving on listener
		listeners = append(listeners, listener)

		// Allow specifying a nil handler if the user just wants the listeners.
		if listenFunc != nil {
			go func(listener net.Listener) {
				err := listenFunc(listener)
				if err != nil {
					// Return the listener and the error it returned.
					errCh <- &ListenerError{
						Listener: listener,
						Err:      err,
					}
				}
			}(listener)
		}
	}

	return listeners, errCh, nil
}
