# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.2] - 2026-12-29

### Fixed
- Decode the AUTH parameter of MAIL before checking the mailbox or `<>`. Quoted local parts and IP literals are accepted. Malformed addresses such as `a..b@example.org` get a 501 reply.

## [1.1.1] - 2026-12-29

### Fixed
- The AUTH parameter of MAIL is checked against its grammar before it is discarded: `<>` or a mailbox in xtext. A value with a bare `=`, a broken `+` escape or no mailbox in it is answered with 501. Any value that was not empty used to pass.

## [1.1.0] - 2026-12-29

### Added
- The server offers PIPELINING and sends the EHLO reply in a single write.
- A submission server parses and discards the AUTH parameter of MAIL (RFC 4954).
- Source routes in MAIL and RCPT paths are accepted and ignored (RFC 5321).

### Fixed
- A passing accept failure, such as a lack of file descriptors, no longer stops `Serve`.
- On shutdown an idle session receives 421 and ends at once instead of holding
  `Serve` until `ShutdownTimeout`.
- A refusal in the middle of DATA reaches a peer that is still sending. The
  connection used to be reset before the reply could be read.
- `Deliver` returns the reply of a peer that refused the message and closed
  while the body was being sent.

### Changed
- The eight-bit scan of an outgoing message reads eight octets at a time.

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
