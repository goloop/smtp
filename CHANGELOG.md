# Changelog

## [Unreleased]

- Update golang.org/x/net for the December 2026 IDNA security fix.

- Add a client reply observer. Classify malformed server commands separately from the previous transaction.

`smtp` serves and delivers RFC 5321 mail over TCP. It separates the protocol session from address policy, authentication and storage.

Client.Probe checks connectivity, TLS and authentication without sending mail.

Expose the remote address, negotiated TLS version and ErrTLSRequired.

Support a validated DANE policy for direct MX delivery through STARTTLS.

Request NOTIFY=NEVER on a null reverse-path when DSN is available.

Add SMTPUTF8 envelope and header negotiation with IDNA conversion.
The module now requires Go 1.26.

Reject invalid Unicode domain labels instead of applying compatibility mappings.

Expose Err8BitMIMERequired before MAIL for eight-bit messages on a seven-bit route.
