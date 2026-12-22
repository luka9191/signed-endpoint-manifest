import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

/// The largest document, in bytes, that can be signed or verified.
const int maxDocumentBytes = 64 * 1024;

/// Two-byte tag that starts every public key and signature blob.
///
/// It identifies this package's pre-hashed Ed25519 mode.
const String algorithmTag = 'ED';

const int keyIdLength = 8;
const int ed25519PublicKeyLength = 32;
const int ed25519SignatureLength = 64;

/// Domain-separation prefix hashed in front of every document.
///
/// A signature from this package therefore never validates as a signature over
/// the bare document bytes, and the other way round. Changing this string
/// changes the wire format.
const String signingContext = 'signed-endpoint-manifest/v1\u0000';

/// BLAKE2b-512 of [signingContext] followed by [document].
///
/// This is the value that Ed25519 signs and verifies.
Future<List<int>> manifestDigest(List<int> document) async {
  final context = utf8.encode(signingContext);
  final message = Uint8List(context.length + document.length)
    ..setAll(0, context)
    ..setAll(context.length, document);
  return (await Blake2b().hash(message)).bytes;
}

/// Parses a key ID written as 16 hexadecimal characters.
List<int> parseKeyId(String id) {
  if (!RegExp(r'^[0-9a-fA-F]{16}$').hasMatch(id)) {
    throw const FormatException(
      'Key ID must contain 16 hexadecimal characters.',
    );
  }
  return <int>[
    for (var i = 0; i < keyIdLength; i++)
      int.parse(id.substring(i * 2, i * 2 + 2), radix: 16),
  ];
}

/// Formats key ID bytes as lowercase hexadecimal.
String formatKeyId(List<int> bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

/// Compares two byte lists. The inputs here are public values, so this does
/// not need to run in constant time.
bool bytesEqual(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}
