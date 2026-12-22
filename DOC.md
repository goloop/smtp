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
greeting. This version accepts DNS hosts and ASCII dot-string mailboxes.
It supports SIZE, 8BITMIME and enhanced status codes.

## Acceptance

A null sender is the empty string. Return Reject with a 4xx or 5xx code for
an explicit refusal. Other errors become temporary failures. A complete
message is staged in TempDir (system temp by default) and removed on return.
Data must commit all accepted recipients durably before returning nil. Limit
disk use at the volume level as well as with MaxBytes and MaxConnections.
Defaults allow 100 connections, 100 recipients, 25 MiB, 1000 commands and
10 minutes for DATA. Invalid framing or overflow during DATA closes the
session after refusal.

## Delivery

Pass one recipient and a complete CRLF message including its final CRLF to
Client.Deliver. Use a guarded DialContext for DNS-selected destinations.
TLS certificates are verified by default. Set RequireTLS for strict transport.
The caller resolves routes and stores retries. Persist a lease before dialing
and mark the ambiguous interval in BeforeCommit. Explicit final refusals have
a Reply. Unknown means the peer may already have accepted the message.
Keep that result distinct from a retryable pre-commit disconnect.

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
