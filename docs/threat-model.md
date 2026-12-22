# Threat model

## Assets

- The endpoint list accepted by a client.
- The signing key used to approve endpoint changes.
- The client's persisted replay state (serial floor and latest issue time).

## In scope

The verifier is designed to reject:

- edits to a document after it was signed, including changes to whitespace;
- signatures made with a key other than the configured public key;
- signatures that were made over the bare document bytes instead of this
  format's domain-separated digest;
- documents with old or repeated serial numbers, when the client has retained
  its serial floor;
- documents that have expired according to the current time or the client's
  retained issue-time floor;
- documents for a different product;
- endpoint values outside the URL rules;
- a document that tries to put another API address ahead of the compiled
  primary;
- oversized input (over 64 KiB), which is refused before any parsing.

A server, CDN or network that only carries the signed bytes can withhold or
replay them, but cannot create a new accepted endpoint list without the signing
key.

The signing tool is designed so that operator mistakes fail safely: it will not
overwrite existing files, will not sign a document the verifier would refuse,
will not reuse a serial, and will not run two signing runs at once for one key.

## Out of scope

- Theft or misuse of the private signing key. The key file is **plaintext**; its
  protection is the offline machine and file permissions, not encryption.
- Another user or malware on the signing machine.
- A compromised client binary or operating system.
- Availability of DNS, TLS, the endpoint, or the carrier that delivers a
  document.
- First installation when every compiled address is already unreachable.
- Resetting or restoring client state in a way that lowers the serial and
  issue-time floors.
- Determining whether a listed endpoint is healthy or safe. The signature
  authenticates the operator's statement; it does not make that statement true.
- Independent review. This code has not been audited.

## Operator rules

Use a dedicated endpoint-signing key, separate from release and update keys. Keep
it offline. Review each endpoint change before signing. Prefer short document
lifetimes you can keep renewing. Keep at least one compiled fallback in every
client release, and test the complete deployment path in a non-production
environment before relying on it.
