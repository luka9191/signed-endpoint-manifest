import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:signed_endpoint_manifest/signed_endpoint_manifest.dart';
import 'package:signed_endpoint_manifest/signing.dart';

/// The clock used by every test unless it says otherwise.
final DateTime fixedNow = DateTime.utc(2026, 12, 21, 12);

const String product = 'example-service';
final Uri primaryApi = Uri.parse('https://api.example.test');

/// A document that the verifier accepts at [fixedNow], with [overrides]
/// applied and the keys in [remove] deleted.
Map<String, Object?> manifestJson({
  Map<String, Object?> overrides = const {},
  Iterable<String> remove = const [],
}) {
  final json = <String, Object?>{
    'schema': 1,
    'kind': 'endpoints',
    'product': product,
    'serial': 1,
    'issued_at': '2026-12-21T00:00:00Z',
    'expires_at': '2027-03-21T00:00:00Z',
    'api': ['https://api.example.test', 'https://api-backup.example.test'],
    'site': ['https://www.example.test'],
    'dl': ['https://downloads.example.test/client/'],
    ...overrides,
  };
  remove.forEach(json.remove);
  return json;
}

/// A signed document together with the key that signed it.
class Signed {
  Signed(this.key, this.bytes, this.signature);

  final SigningKey key;
  final Uint8List bytes;
  final String signature;

  Signed copyWith({Uint8List? bytes, String? signature}) =>
      Signed(key, bytes ?? this.bytes, signature ?? this.signature);
}

Future<Signed> signBytes(List<int> bytes, {SigningKey? key}) async {
  final signingKey = key ?? await generateSigningKey();
  return Signed(
    signingKey,
    Uint8List.fromList(bytes),
    await signDocument(signingKey, bytes),
  );
}

Future<Signed> signJson(Object? json, {SigningKey? key}) =>
    signBytes(utf8.encode(jsonEncode(json)), key: key);

/// Runs the verifier with test defaults. Each argument overrides one input.
Future<VerificationResult> verify(
  Signed signed, {
  String? publicKeyLine,
  Uri? primary,
  String? expectedProduct,
  int serialFloor = 0,
  DateTime? notBefore,
  DateTime? now,
  Duration? allowedFutureSkew,
}) {
  return verifyEndpointManifest(
    signed.bytes,
    signed.signature,
    publicKeyLine: publicKeyLine ?? signed.key.publicKeyLine,
    primaryApi: primary ?? primaryApi,
    expectedProduct: expectedProduct ?? product,
    serialFloor: serialFloor,
    notBefore: notBefore,
    now: now ?? fixedNow,
    allowedFutureSkew: allowedFutureSkew ?? const Duration(minutes: 5),
  );
}

/// Builds a signature file by hand, so tests can produce malformed ones.
String signatureFile(List<int> blob,
        {String comment = 'untrusted comment: x'}) =>
    '$comment\n${base64.encode(blob)}\n';

/// Signs the bare document bytes with no domain-separation prefix.
///
/// This is how a verifier without the context string would expect signatures
/// to be made, and this package must refuse them.
Future<Signed> signWithoutContext(List<int> bytes) async {
  final key = await generateSigningKey();
  final pair = await Ed25519().newKeyPairFromSeed(key.privateSeed);
  final digest = (await Blake2b().hash(bytes)).bytes;
  final signature = await Ed25519().sign(digest, keyPair: pair);
  final blob = <int>[
    ...'ED'.codeUnits,
    for (var i = 0; i < 8; i++)
      int.parse(key.id.substring(i * 2, i * 2 + 2), radix: 16),
    ...signature.bytes,
  ];
  return Signed(key, Uint8List.fromList(bytes), signatureFile(blob));
}
