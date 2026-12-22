# Signed endpoint manifests

A small Dart library and command line tool for signing and verifying endpoint
lists. It is for clients that need to learn service addresses after release,
while approval of those addresses stays with an offline signing key.

A relay server, CDN or network can carry the signed files, withhold them or
replay them, but it cannot create a new list that a client accepts.

> **Status:** version 0.1, unaudited. It uses standard primitives (Ed25519 and
> BLAKE2b-512 from [`package:cryptography`](https://pub.dev/packages/cryptography))
> inside a small custom envelope. Read the [threat model](docs/threat-model.md)
> before relying on it.

## What the client checks

The client verifies the signature over the exact document bytes **before** it
parses any JSON. It then checks the product name, serial number, timestamps,
URL rules, and that the compiled primary address is still first. If any check
fails, the client keeps the endpoints it already has. Every refusal has a
machine-readable `RejectionReason` for logs and tests.

## Client usage

A client imports only the verifier:

```dart
import 'package:signed_endpoint_manifest/signed_endpoint_manifest.dart';

final result = await verifyEndpointManifest(
  documentBytes,      // the exact bytes that were downloaded
  signatureText,      // the downloaded signature file
  publicKeyLine: compiledPublicKey,
  primaryApi: Uri.parse('https://api.example.test'),
  expectedProduct: 'example-service',
  serialFloor: saved.serial,          // 0 on first run
  notBefore: saved.latestIssuedAt,    // null on first run
);

final manifest = result.manifest;
if (manifest == null) {
  log('rejected: ${result.reason!.message}');
  return; // keep using the current endpoints
}

// Persist both values together, then use manifest.api, .site and .dl.
saved.update(serial: manifest.serial, latestIssuedAt: manifest.issuedAt);
```

`serialFloor` and `notBefore` are the client's replay history. Store them
atomically with each accepted document. See [client state](docs/format.md#client-state).

## Command line

Requires Dart 3.5 or newer.

```sh
dart pub get

# 1. Create a key pair. Keep the private key offline.
dart run bin/endpoint_manifest.dart keygen \
  --private ./keys/endpoints.private.json \
  --public ./keys/endpoints.pub

# 2. Edit examples/endpoints.json, then sign it.
dart run bin/endpoint_manifest.dart sign \
  --private ./keys/endpoints.private.json \
  --input ./examples/endpoints.json \
  --signature ./endpoints.sig \
  --primary-api https://api.example.test \
  --product example-service

# 3. Verify it the way a client would.
dart run bin/endpoint_manifest.dart verify \
  --public ./keys/endpoints.pub \
  --input ./examples/endpoints.json \
  --signature ./endpoints.sig \
  --primary-api https://api.example.test \
  --product example-service
```

Before signing, set `issued_at` to the current time and `expires_at` to a short
time later. The bundled example expires on 2027-03-21. Choose the shortest
lifetime you can keep renewing. Keep the client's compiled primary address first
in `api`, and set `product` to the identifier compiled into that client.

`sign` verifies the document locally, reserves its serial in a `.serial` file
next to the private key, and only then writes the signature. It refuses to
overwrite any existing file and refuses a serial that is not higher than the last
one. Keep the `.serial` file with the key if you move it.

Unknown or repeated options are errors. Exit codes: `0` success, `1` document
or request refused, `2` usage or file error.

## Packages

| Import | For |
| --- | --- |
| `package:signed_endpoint_manifest/signed_endpoint_manifest.dart` | Clients. Verification only. |
| `package:signed_endpoint_manifest/signing.dart` | The signing machine. Do not ship this in a client. |

## Limits

A signature stops a relay server or network from changing the endpoint list. A
retained serial floor rejects replayed documents, and expiry limits how long an
accepted document stays valid. Keeping the compiled primary first stops a
document from replacing the address the installed build already trusts.

This cannot make a blocked first install reachable, check whether an endpoint is
healthy, or protect a client after its signing key or binary is compromised. A
distributor can still withhold a document. **The private key file is plaintext.**
Keep it offline, back it up securely, and never commit it or put it on the
server that hosts the documents.

More detail: [format and operating notes](docs/format.md) and the
[threat model](docs/threat-model.md).

## Development

```sh
dart pub get
dart format --output=none --set-exit-if-changed .
dart analyze
dart test
```

The example hosts use the reserved `.test` domain. Do not add production keys,
service addresses or user data to this repository. To report a security problem,
see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
