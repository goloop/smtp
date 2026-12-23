# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-23

First release.

### Added
- Server for mail transfer and authenticated submission, with STARTTLS and implicit TLS.
- Client delivery with the last stage, reply and an ambiguous commit indicator.
- `Client.Probe` to check connectivity, TLS and authentication without sending mail.
- SMTPUTF8 envelope and header negotiation with IDNA conversion. Invalid Unicode domain labels are rejected.
- `Err8BitMIMERequired` before MAIL for eight-bit messages on a seven-bit route.
- Validated DANE policy for direct MX delivery through STARTTLS.
- NOTIFY=NEVER on a null reverse-path when DSN is available.
- Remote address, negotiated TLS version and `ErrTLSRequired` for reporting.
- Reply observers for the client and the server.
