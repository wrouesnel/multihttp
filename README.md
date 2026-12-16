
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

Servers are started by specifying addresses with URL-like schemas:

* `unix:///var/run/server.socket` : open a Unix socket file on /var/run/server
* `tcp://0.0.0.0:80` : listen on tcp port 80.
* `tcps://0.0.0.0:443?tlscert=/path/to/file/in/pem/format.crt&tlskey=/path/to/file/in/pem/format.pem`
* `unixs:///var/run/server.socket?tlscert=/path/to/file/in/pem/format.crt&tlskey=/path/to/file/in/pem/format.pem`

With TLS client authentication:

* `tcps://0.0.0.0:443?tlscert=/path/to/file/in/pem/format.crt&tlskey=/path/to/file/in/pem/format.pem&tlsclientca=/path/to/cert`

`tlsclientcert` sets how client certificates are handled: `none`, `request`, `require`,
`verifyifgiven` or `requireandverify`. It defaults to `requireandverify` when `tlsclientca`
is given, and to `none` otherwise. The two verifying modes need `tlsclientca`, so that clients
are never verified against the system's public roots.

Accepted TCP connections, TLS ones included, get 3-minute keep-alives.

Errors from `ParseAddress` and `Listen` wrap the package's `Err*` values: match them with
`errors.Is`. A listener that stops serving sends a `*ListenerError` (carrying the listener and
its error in `Error`) on the channel `Listen` returns.

## Development

multihttp is a plain Go library with no build tooling of its own:

* `go test ./...` runs the tests.
* `go generate ./...` regenerates `multihttp_enum.go` with the pinned `go-enum` tool (see the
  `tool` directive in `go.mod`).
* CI runs `golangci-lint` v2 (configured by `.golangci.yml`) and checks formatting and that
  generated code is current.
