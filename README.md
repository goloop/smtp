[![deps.dev](https://img.shields.io/badge/deps.dev-insights-4c8dbc)](https://deps.dev/go/github.com%2Fgoloop%2Fsmtp) [![License](https://img.shields.io/badge/license-MIT-brightgreen)](https://github.com/goloop/smtp/blob/master/LICENSE) [![Go Reference](https://img.shields.io/badge/godoc-reference-blue)](https://pkg.go.dev/github.com/goloop/smtp) [![Stay with Ukraine](https://img.shields.io/static/v1?label=Stay%20with&message=Ukraine%20%E2%99%A5&color=ffD700&labelColor=0057B8&style=flat)](https://u24.gov.ua/)

# smtp

`smtp` serves and delivers RFC 5321 mail over TCP. It separates the protocol session from address policy, authentication and storage.

## Features

- **Two listener roles** for unauthenticated transfer and authenticated submission.
- **TLS** with STARTTLS, implicit TLS and SASL PLAIN inside TLS.
- **Bounded transactions** with strict line framing and temporary file staging.
- **Pipelining** on the server, with the whole EHLO reply in a single write.
- **Graceful shutdown** that ends idle sessions at once and lets active ones finish.
- **International mail** with optional SMTPUTF8, 8BITMIME and Unicode domain conversion.
- **Capability checks** stop before MAIL when 8BITMIME or SMTPUTF8 is missing.
- **Reply observers** for commands, codes and elapsed time in both directions.
- **Delivery results** with the last stage, reply and an ambiguous commit indicator.

## Installation

```sh
go get github.com/goloop/smtp
```

```go
import "github.com/goloop/smtp"
```

Requires Go 1.26 or newer. Domain conversion uses Go's extended networking library.

## Quick start

```go
package main

import (
    "context"
    "fmt"
    "os"

    "github.com/goloop/smtp"
)

func main() {
    raw, err := os.ReadFile("letter.eml")
    if err != nil {
        panic(err)
    }
    c := smtp.Client{Hostname: "sender.example.org", RequireTLS: true}
    result, err := c.Deliver(context.Background(), "mx.example.com:25",
        "a@example.org", "b@example.com", raw)
    fmt.Println(result.Stage, result.Reply.Code, result.Unknown, err)
}
```

## Documentation

- [DOC.md](DOC.md) / [DOC.UK.md](DOC.UK.md)
- [pkg.go.dev/github.com/goloop/smtp](https://pkg.go.dev/github.com/goloop/smtp)
- [CHANGELOG.md](CHANGELOG.md)

## Contributing

Before submitting a change, run `go test -race ./...`, `go vet ./...` and `gofmt -l .`.

## License

MIT - [LICENSE](LICENSE).

## Release v1.1.0

Pipelining, prompt shutdown of idle sessions, refusals that reach a sending peer and the AUTH parameter of MAIL.
