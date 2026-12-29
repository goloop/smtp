[![deps.dev](https://img.shields.io/badge/deps.dev-insights-4c8dbc)](https://deps.dev/go/github.com%2Fgoloop%2Fsmtp) [![License](https://img.shields.io/badge/license-MIT-brightgreen)](https://github.com/goloop/smtp/blob/master/LICENSE) [![Go Reference](https://img.shields.io/badge/godoc-reference-blue)](https://pkg.go.dev/github.com/goloop/smtp) [![Stay with Ukraine](https://img.shields.io/static/v1?label=Stay%20with&message=Ukraine%20%E2%99%A5&color=ffD700&labelColor=0057B8&style=flat)](https://u24.gov.ua/)

# smtp

`smtp` приймає та доставляє пошту RFC 5321 через TCP. Застосунок відповідає за авторизацію, маршрути та збереження.

## Можливості

- Окремі режими обміну між серверами та клієнтського надсилання.
- STARTTLS, TLS від початку сеансу та SASL PLAIN через TLS.
- Обмеження ресурсів, перевірка CRLF та тимчасове зберігання.
- PIPELINING на сервері та відповідь EHLO одним записом.
- Зупинка, що одразу завершує неактивні сесії і дає активним закінчити роботу.
- Міжнародна пошта через SMTPUTF8, 8BITMIME і перетворення доменів Unicode.
- Перевірка потрібних розширень 8BITMIME та SMTPUTF8 перед командою MAIL.
- Спостереження за етапами, кодами та затримкою в обох напрямках.
- Результат з етапом, кодом та ознакою невідомого підтвердження.

## Встановлення

```sh
go get github.com/goloop/smtp
```

```go
import "github.com/goloop/smtp"
```

Потрібен Go 1.26 або новіший. Для перетворення доменів використовується розширена мережева бібліотека Go.

## Швидкий старт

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

## Документація

- [DOC.md](DOC.md) / [DOC.UK.md](DOC.UK.md)
- [pkg.go.dev/github.com/goloop/smtp](https://pkg.go.dev/github.com/goloop/smtp)
- [CHANGELOG.md](CHANGELOG.md)

## Як долучитися

Перед змінами перевірте `go test -race ./...`, `go vet ./...` та `gofmt -l .`.

## Ліцензія

MIT - [LICENSE](LICENSE).

## Реліз v1.1.0

PIPELINING, швидке завершення неактивних сесій під час зупинки, відмови, що доходять до клієнта посеред надсилання, та параметр AUTH команди MAIL.
