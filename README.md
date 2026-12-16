
[![Build and Test](https://github.com/wrouesnel/multihttp/actions/workflows/integration.yml/badge.svg)](https://github.com/wrouesnel/multihttp/actions/workflows/integration.yml)
[![Coverage Status](https://coveralls.io/repos/github/wrouesnel/multihttp/badge.svg?branch=main)](https://coveralls.io/github/wrouesnel/multihttp?branch=main)
[![Go Report Card](https://goreportcard.com/badge/github.com/wrouesnel/multihttp)](https://goreportcard.com/report/github.com/wrouesnel/multihttp)

# MultiHTTP - Easily start multiple HTTP listeners

Usage
```
go get github.com/wrouesnel/multihttp@v1
```

Simple library to allow easily starting multiple HTTP/HTTPS listener services.

It supports both HTTP and HTTPS servers, and allows specifying different
certificate packages for each HTTPS listener.

## Address format

Servers are started by specifying addresses with URL-like schemas:

* `unix:///var/run/server.socket` : open a Unix socket file at `/var/run/server.socket`.
* `tcp://0.0.0.0:80` : listen on TCP port 80 on every address. `tcp://[::]:80` and `tcp://:80`
  mean the same: Go opens wildcard sockets dual-stack (IPv4 and IPv6), so don't list two of them,
  or a wildcard and a specific IPv6 address, on the same port.
* `tcps://0.0.0.0:443?tlscert=/path/to/file/in/pem/format.crt&tlskey=/path/to/file/in/pem/format.pem`
* `unixs:///var/run/server.socket?tlscert=/path/to/file/in/pem/format.crt&tlskey=/path/to/file/in/pem/format.pem`

With TLS client authentication:

* `tcps://0.0.0.0:443?tlscert=/path/to/file/in/pem/format.crt&tlskey=/path/to/file/in/pem/format.pem&tlsclientca=/path/to/cert`

Parsing is strict, so a mistake is an error rather than being silently ignored:

* Addresses must start `scheme://`.
* `tcp` and `tcps` need `host:port`, with a numeric port from 0 to 65535; they take no path (a
  bare trailing `/` is allowed).
* `unix` and `unixs` need an absolute socket path after `://` with no host (so three slashes:
  `unix:///run/app.sock`). Escape `%`, `?` and `#` in a path as `%25`, `%3F` and `%23`.
* Every query parameter must be `key=value` with a non-empty value, and given once. Unknown
  parameters are errors, as are TLS parameters on `tcp` or `unix`.
* Values are percent-decoded (so write a literal `%` as `%25`), but `+` is kept as a literal `+`
  (not a space), so file paths containing it work.

### Parameters

| Parameter | Schemes | Default | Meaning |
|---|---|---|---|
| `tlscert`, `tlskey` | `tcps`, `unixs` | required | PEM certificate (chain) and private key files. |
| `tlsclientca` | `tcps`, `unixs` | none | PEM file of CAs that client certificates are verified against. |
| `tlsclientcert` | `tcps`, `unixs` | `requireandverify` with `tlsclientca`, else `none` | How client certificates are handled, see below. |
| `optional` | all | `false` | `true` lets `Listen` carry on if this address can't be listened on. Only `true` and `false` are accepted. |
| `readtimeout` | all | `0` (none) | `http.Server.ReadTimeout`: the whole request, body included. |
| `readheadertimeout` | all | `0` (none) | `http.Server.ReadHeaderTimeout`: the request headers. |
| `writetimeout` | all | `0` (none) | `http.Server.WriteTimeout`: from the end of the request headers to the end of the response. |
| `idletimeout` | all | `0` (none) | `http.Server.IdleTimeout`: between keep-alive requests. |

`tlsclientcert` modes:

* `none`: don't ask for a client certificate.
* `request`: ask for one, but accept any certificate or none, unverified.
* `require`: require one, but accept any certificate, unverified.
* `verifyifgiven`: accept no certificate, or one that verifies against `tlsclientca`.
* `requireandverify`: require a certificate that verifies against `tlsclientca`.

The verifying modes need `tlsclientca`, so that clients are never verified against the system's
public roots. The non-verifying modes reject `tlsclientca`, which they would otherwise only
advertise to clients and never check. TLS listeners accept TLS 1.2 and later, and serve HTTP/1.1.

Timeouts are Go durations such as `30s` or `5m`. By default there are none, as in v1.0.0, so a
slow or stalled client can hold a connection open indefinitely: set at least `readheadertimeout`
on listeners exposed to untrusted clients. The shortest of `readtimeout`, `readheadertimeout` and
`writetimeout` also bounds the TLS handshake.
They apply only to `Listen`; `ListenFunc` does its own serving and rejects addresses that set
them.

Accepted TCP connections, TLS ones included, get 3-minute keep-alives.

## Starting listeners

`Listen` parses every address before listening on any. Then:

* If an address is invalid, or a listener without `optional=true` can't be created, `Listen`
  closes the listeners it already created and returns nil listeners and an error. No handler has
  run by then.
* An `optional=true` address that can't be listened on (say, its port is taken) is skipped.
  `ListenWithSkipped` and `ListenFuncWithSkipped` return the skipped addresses' errors. If no
  listener at all is created, including when no addresses are given, `Listen` fails with
  `ErrNoListeners`. `optional` doesn't excuse an address that fails to parse, but anything the
  operating system rejects when listening counts as a listen failure (for example a Unix socket
  path longer than the system allows).
* A listener that later stops serving sends a `*ListenerError` (carrying the listener, and its
  error in the `Error` field) on the channel `Listen` returns. The channel is never closed.

Errors from `ParseAddress` and `Listen` wrap the package's `Err*` values: match them with
`errors.Is`. `Listen`'s errors carry an `*AddressError` naming the failing address: get it with
`errors.As` (an empty address list is the one error without one).

Closing a Unix socket listener (`Close` or `CloseAndCleanUpListeners`) removes its socket file,
but only if the file at that path is still the socket the listener created. A socket another
process has bound there since, for example while restarting, is left alone.

## Changes from v1.0.0

The API only gains additions, and v1.0.0 callers compile unchanged. Behaviour changes to check
when upgrading:

* **Strict parsing.** Addresses v1.0.0 accepted while ignoring part of them are now errors, so a
  program that started before may refuse to start. Examples: a path on a TCP address
  (`tcp://0.0.0.0:9115/metrics`), unknown or misspelled parameters (`tlsclientCA=`), TLS
  parameters on `tcp://` or `unix://`, an empty query (`tcp://host:80?`), two slashes on a Unix
  address (`unix://var/run/x.sock` used to listen on `/run/x.sock`), and a trailing `/` on a
  socket path.
* **Client certificates.** `tlsclientca` with `tlsclientcert=none`, `request` or `require` is
  rejected, and a client CA file with no PEM certificates is an error. v1.0.0 started a server
  that rejected every client.
* **TLS 1.2 minimum.** v1.0.0 used Go's default, which allows TLS 1.0 and 1.1 when the program's
  own `go.mod` says a Go version before 1.22 (`GODEBUG=tls10server=1`). TLS listeners now always
  require TLS 1.2 or later.
* **Startup failures.** If an address fails, `Listen` now closes the listeners it already opened
  and returns none. v1.0.0 returned them, some already serving. An empty address list is now an
  `ErrNoListeners` error instead of zero listeners and a channel that never sends.
* **Errors** wrap `Err*` values with `%w` (use `errors.Is`) instead of the `errwrap` package. A
  `tcps://` address with no `tlscert` now fails with `ErrErrorMissingTLSParameters`.
* **Unix socket listeners** are returned as this package's own type instead of
  `*net.UnixListener`, so that closing one only removes its own socket file. Code that
  type-asserts them to `*net.UnixListener` must change.

## Development

multihttp is a plain Go library with no build tooling of its own:

* `go test ./...` runs the tests, which use only the standard library. The library supports
  Go 1.22 and later; CI tests on 1.22 and the current release, and requires 100% statement
  coverage.
* `go generate ./...` regenerates `multihttp_enum.go` with the pinned `go-enum` tool. It needs
  Go 1.26 or later. The tool is declared in `tools/go.mod`, a separate module, so the library's
  own `go.mod` has no dependencies for consumers to inherit.
* CI runs `golangci-lint` v2 (configured by `.golangci.yml`) and checks formatting and that
  generated code is current.
