# Changelog

## 0.1.0

First public version.

- `verifyEndpointManifest` returns a `VerificationResult` with a
  `RejectionReason` instead of a bare null.
- Verification and signing are separate libraries, so a client imports only
  `package:signed_endpoint_manifest/signed_endpoint_manifest.dart`.
- Signatures cover `BLAKE2b-512("signed-endpoint-manifest/v1\0" || document)`,
  which separates this format from signatures over bare document bytes.
- The CLI rejects unknown and repeated options, creates files exclusively, sets
  the private key to owner-only before writing it, and takes a lock around the
  serial counter.
- Test suite, CI, license and security policy.
