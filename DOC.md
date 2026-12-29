# smtp

## Listening

Create a Server with a DNS Hostname, a Recipient policy and a Data callback.
Serve accepts a listener and drains sessions on cancellation. ServeConn owns
one connection. Callbacks for separate connections may run concurrently.
A transfer callback should accept only known local destinations. Check the
envelope again with the sender and message headers at acceptance time.

Submission requires TLSConfig and Authenticate. Return an opaque identity on
success, an empty identity for failure or a temporary error for outages.
AUTH PLAIN is only advertised after TLS. A successful STARTTLS resets the
greeting. By default the envelope uses DNS hosts and ASCII dot-string mailboxes.
It supports PIPELINING, SIZE, 8BITMIME and enhanced status codes. A source
route in a path is accepted and ignored. A submission server parses and
discards the AUTH parameter of MAIL (RFC 4954). Its decoded value must be
`<>` or a mailbox. Quoted local parts and IP address literals are valid in
this parameter. The envelope address rules still apply to senders and recipients.

The server adds no trace fields. Prepend Received in the Data callback, and
Return-Path at final delivery.

A passing accept failure, such as a lack of file descriptors, is retried
with a growing pause of up to one second. On cancellation a session that
waits for a command receives 421 4.3.2 and ends at once. A session in the
middle of a command or a message finishes it within ShutdownTimeout.

## Acceptance

A null sender is the empty string. Return Reject with a 4xx or 5xx code for
an explicit refusal. Other errors become temporary failures. A complete
message is staged in TempDir (system temp by default) and removed on return.
Data must commit all accepted recipients durably before returning nil. Limit
disk use at the volume level as well as with MaxBytes and MaxConnections.
Defaults allow 100 connections, 100 recipients, 25 MiB, 1000 commands and
10 minutes for DATA. Invalid framing or overflow during DATA closes the
session after refusal. The server first ends its own side and discards up
to MaxBytes of input for at most 30 seconds, so the refusal reaches a peer
that is still sending instead of a connection reset.

## Delivery

Pass one recipient and a complete CRLF message including its final CRLF to
Client.Deliver. Use a guarded DialContext for DNS-selected destinations.
TLS certificates are verified by default. Set RequireTLS for strict transport.
The caller resolves routes and stores retries. Persist a lease before dialing
and mark the ambiguous interval in BeforeCommit. Explicit final refusals have
a Reply. Unknown means the peer may already have accepted the message.
Keep that result distinct from a retryable pre-commit disconnect. When the
peer refuses a message and closes while the body is being sent, Deliver
returns that Reply if it can still be read, and the write error otherwise.

Client.Probe checks a configured relay or an operator-controlled test host.
It uses the same transport and credentials as Deliver and ends the session
after NOOP. Success confirms connectivity, not acceptance of a sender.

Result.Remote records the connected peer even if the TLS negotiation fails.
Result.TLSVersion reports the negotiated version or zero. Check for
ErrTLSRequired to distinguish an absent STARTTLS offer from a bad certificate.

### Direct MX authentication

Client.DANE accepts a fresh usable DNSSEC TLSA policy for one exchange.
The client requires STARTTLS, uses the policy name for SNI and authenticates
the peer via the policy. Do not retry the same host without the policy.
A DNSSEC error disqualifies the destination before dialing. When secure
records exist but all associations are unsupported, leave DANE unset and
set RequireTLS. Never set DANE for password relay connections.

When the SMTP reverse-path is empty, Deliver requests NOTIFY=NEVER if the peer advertises DSN (RFC 3461, RFC 3834). Regular submissions do not set this option.

## International mail

Enable Server.SMTPUTF8 only when the complete delivery path can handle
UTF-8 addresses, international headers and local failure notifications.
Envelope.SMTPUTF8 reflects this transaction's MAIL parameter. Without it
the server rejects non-ASCII senders (550 5.6.7), recipients (553 5.6.7)
and top-level headers (554 5.6.9). A UTF-8 body alone does not require it.

Mailbox preserves local part bytes and converts the domain to ASCII using
IDNA. ValidUTF8Address accepts the same profile. ValidAddress remains ASCII.
This profile excludes quoted local parts, literals and invisible formatting
controls. Local parts are limited to 64 octets and paths to 254 octets
excluding angle brackets. Apply any normalization policy at the destination.

Deliver detects envelope and top-level header requirements. For MIME, the
caller must also check headers of child entities and set RequireSMTPUTF8
if any require it. Result.SMTPUTF8 records the peer's capability after
STARTTLS. ErrSMTPUTF8Required occurs before MAIL, without transmitting
the message. Try another eligible MX or report the failure to the sender.
See [RFC 6531](https://www.rfc-editor.org/rfc/rfc6531) and
[RFC 6532](https://www.rfc-editor.org/rfc/rfc6532).

When a message contains eight-bit content and the peer does not offer
8BITMIME, Deliver returns Err8BitMIMERequired with stage "8bitmime".
It sends no MAIL command. A caller may try another MX. If all reachable
hosts lack this capability, consider delivery status 5.6.3 (RFC 6152).
The client never rewrites signed content.

## Reply observers

Server.Observe reports replies with uppercase command names. The initial
greeting uses an empty name. Unknown commands use OTHER. DATA has a
preliminary 354 reply and a final reply after storage. Count only the
final 250 as accepted mail.

Client.Observe reports the banner, ehlo, helo, starttls, auth, noop,
mail, rcpt, data and commit stages when attempted. Code zero means the
request failed before a complete reply. The final commit response covers
the time following the DATA terminator. Use Result for TLS and ambiguous
outcomes. The callbacks run inline and can overlap on separate connections.
Keep them quick and protect shared counters.
