import 'dart:convert';
import 'dart:math';

import 'package:cryptography/cryptography.dart';

import 'format.dart';

const String _packageAlgorithm = 'Ed25519+BLAKE2b-512';

/// An Ed25519 signing key and its public half.
///
/// The private seed is held in plaintext. Treat every instance and every
/// serialized copy as a secret.
class SigningKey {
  const SigningKey({
    required this.id,
    required this.privateSeed,
    required this.publicKey,
  });

  /// 16 hexadecimal characters that select a candidate key during verification.
  final String id;

  /// The 32-byte Ed25519 seed.
  final List<int> privateSeed;

  /// The 32-byte Ed25519 public key.
  final List<int> publicKey;

  /// The one-line public key to ship inside the client.
  String get publicKeyLine => base64.encode(<int>[
        ...algorithmTag.codeUnits,
        ...parseKeyId(id),
        ...publicKey,
      ]);

  Map<String, Object> toJson() => <String, Object>{
        'schema': 1,
        'algorithm': _packageAlgorithm,
        'key_id': id,
        'private_seed': base64.encode(privateSeed),
        'public_key': base64.encode(publicKey),
      };

  /// Reads this package's key layout or the common `ED` key envelope
  /// (`alg`, `key_id`, `private`, `public`).
  ///
  /// Throws [FormatException] when the key is malformed or when the private
  /// seed does not produce the stored public key.
  static Future<SigningKey> fromJson(Map<String, dynamic> json) async {
    final isPackageKey = json['schema'] == 1 &&
        json['algorithm'] == _packageAlgorithm &&
        json['private_seed'] is String &&
        json['public_key'] is String;
    final isEnvelopeKey = json['alg'] == algorithmTag &&
        json['private'] is String &&
        json['public'] is String;
    if ((!isPackageKey && !isEnvelopeKey) || json['key_id'] is! String) {
      throw const FormatException('Unsupported or malformed signing key.');
    }

    final id = json['key_id'] as String;
    final seed = base64.decode(
      (isPackageKey ? json['private_seed'] : json['private']) as String,
    );
    final storedPublic = base64.decode(
      (isPackageKey ? json['public_key'] : json['public']) as String,
    );
    if (seed.length != 32 || storedPublic.length != ed25519PublicKeyLength) {
      throw const FormatException('The key material has the wrong length.');
    }
    parseKeyId(id);

    final pair = await Ed25519().newKeyPairFromSeed(seed);
    final actualPublic = (await pair.extractPublicKey()).bytes;
    if (!bytesEqual(actualPublic, storedPublic)) {
      throw const FormatException('The private and public keys do not match.');
    }
    return SigningKey(id: id, privateSeed: seed, publicKey: storedPublic);
  }
}

/// Creates a new random key pair with a random key ID.
Future<SigningKey> generateSigningKey() async {
  final pair = await Ed25519().newKeyPair();
  final seed = await pair.extractPrivateKeyBytes();
  final public = (await pair.extractPublicKey()).bytes;
  final random = Random.secure();
  final id =
      formatKeyId(List<int>.generate(keyIdLength, (_) => random.nextInt(256)));
  return SigningKey(id: id, privateSeed: seed, publicKey: public);
}

/// Serializes [key] in this package's key layout (plaintext JSON).
String encodeKeyFile(SigningKey key) => jsonEncode(key.toJson());

/// Parses the text of a key file written by [encodeKeyFile] or by a tool that
/// uses the `ED` key envelope.
Future<SigningKey> decodeKeyFile(String text) async {
  final Object? decoded;
  try {
    decoded = jsonDecode(text);
  } on FormatException {
    throw const FormatException('Signing key must be a JSON object.');
  }
  if (decoded is! Map<String, dynamic>) {
    throw const FormatException('Signing key must be a JSON object.');
  }
  try {
    return await SigningKey.fromJson(decoded);
  } on FormatException {
    rethrow;
  } catch (_) {
    // Bad base64 and similar decoding problems.
    throw const FormatException('Unsupported or malformed signing key.');
  }
}

/// Signs [documentBytes] and returns the two-line signature file text.
///
/// This does not check the document's contents. The CLI runs the verifier on
/// the result before it writes anything.
Future<String> signDocument(SigningKey key, List<int> documentBytes) async {
  if (documentBytes.isEmpty || documentBytes.length > maxDocumentBytes) {
    throw const FormatException('Document must be between 1 byte and 64 KiB.');
  }
  final pair = await Ed25519().newKeyPairFromSeed(key.privateSeed);
  final derivedPublic = (await pair.extractPublicKey()).bytes;
  if (!bytesEqual(derivedPublic, key.publicKey)) {
    throw const FormatException('Private and public key do not match.');
  }
  final signature = await Ed25519().sign(
    await manifestDigest(documentBytes),
    keyPair: pair,
  );
  final blob = <int>[
    ...algorithmTag.codeUnits,
    ...parseKeyId(key.id),
    ...signature.bytes,
  ];
  return 'untrusted comment: signed endpoint manifest ${key.id}\n'
      '${base64.encode(blob)}\n';
}
