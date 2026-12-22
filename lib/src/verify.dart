import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

import 'format.dart';

/// Why [verifyEndpointManifest] refused a document.
///
/// The reasons are meant for logs, tooling and tests. A client should treat
/// every rejection the same way: keep using the endpoints it already has.
enum RejectionReason {
  invalidArguments('The verifier was called with invalid arguments.'),
  documentSize('The document is empty or larger than 64 KiB.'),
  malformedSignature('The signature file is malformed.'),
  malformedPublicKey('The public key is malformed.'),
  unsupportedAlgorithm('The key or signature uses an unsupported algorithm.'),
  keyIdMismatch('The signature names a different key than the trusted one.'),
  badSignature('The signature does not match the document and trusted key.'),
  malformedDocument('The signed document is not a valid JSON object.'),
  unsupportedDocument('The document has an unsupported schema or kind.'),
  wrongProduct('The document is for a different product.'),
  staleSerial('The serial number is not above the stored serial floor.'),
  invalidTimestamp('A timestamp is missing, malformed, or out of order.'),
  notYetValid('The document was issued too far in the future.'),
  expired('The document has expired.'),
  invalidUrl('An endpoint list contains a URL that breaks the URL rules.'),
  primaryMismatch('The compiled primary API address is not listed first.');

  const RejectionReason(this.message);

  /// A short English description of the reason.
  final String message;
}

/// A document that [verifyEndpointManifest] accepted.
class EndpointManifest {
  const EndpointManifest({
    required this.serial,
    required this.issuedAt,
    required this.expiresAt,
    required this.api,
    required this.site,
    required this.dl,
  });

  final int serial;
  final DateTime issuedAt;
  final DateTime expiresAt;
  final List<String> api;
  final List<String> site;
  final List<String> dl;
}

/// The outcome of [verifyEndpointManifest]: a manifest or a reason.
class VerificationResult {
  const VerificationResult.accepted(EndpointManifest this.manifest)
      : reason = null;
  const VerificationResult.rejected(RejectionReason this.reason)
      : manifest = null;

  /// The accepted document, or null when the document was rejected.
  final EndpointManifest? manifest;

  /// Why the document was rejected, or null when it was accepted.
  final RejectionReason? reason;

  bool get isAccepted => manifest != null;
}

const int _publicBlobLength = 2 + keyIdLength + ed25519PublicKeyLength;
const int _signatureBlobLength = 2 + keyIdLength + ed25519SignatureLength;

/// Verifies the signature before decoding JSON, then applies the document rules.
///
/// Persist the accepted serial and issue time, and pass them back as
/// [serialFloor] and [notBefore] on the next call. [now] exists for tests.
Future<VerificationResult> verifyEndpointManifest(
  Uint8List documentBytes,
  String signatureText, {
  required String publicKeyLine,
  required Uri primaryApi,
  required String expectedProduct,
  required int serialFloor,
  DateTime? notBefore,
  DateTime? now,
  Duration allowedFutureSkew = const Duration(minutes: 5),
}) async {
  VerificationResult reject(RejectionReason reason) =>
      VerificationResult.rejected(reason);

  final primary = _checkedUrl(primaryApi.toString(), allowPath: false);
  if (expectedProduct.isEmpty ||
      serialFloor < 0 ||
      allowedFutureSkew.isNegative ||
      primary == null) {
    return reject(RejectionReason.invalidArguments);
  }
  if (documentBytes.isEmpty || documentBytes.length > maxDocumentBytes) {
    return reject(RejectionReason.documentSize);
  }

  final signatureLines = const LineSplitter().convert(signatureText);
  if (signatureLines.length < 2) {
    return reject(RejectionReason.malformedSignature);
  }

  final Uint8List publicBlob;
  try {
    publicBlob = base64.decode(publicKeyLine.trim());
  } on FormatException {
    return reject(RejectionReason.malformedPublicKey);
  }
  final Uint8List signatureBlob;
  try {
    signatureBlob = base64.decode(signatureLines[1].trim());
  } on FormatException {
    return reject(RejectionReason.malformedSignature);
  }

  // Public key: tag (2) + key id (8) + Ed25519 key (32).
  // Signature: tag (2) + key id (8) + Ed25519 signature (64).
  if (publicBlob.length != _publicBlobLength) {
    return reject(RejectionReason.malformedPublicKey);
  }
  if (signatureBlob.length != _signatureBlobLength) {
    return reject(RejectionReason.malformedSignature);
  }
  if (String.fromCharCodes(publicBlob.sublist(0, 2)) != algorithmTag ||
      String.fromCharCodes(signatureBlob.sublist(0, 2)) != algorithmTag) {
    return reject(RejectionReason.unsupportedAlgorithm);
  }
  if (!bytesEqual(
    publicBlob.sublist(2, 2 + keyIdLength),
    signatureBlob.sublist(2, 2 + keyIdLength),
  )) {
    return reject(RejectionReason.keyIdMismatch);
  }

  final key = SimplePublicKey(
    publicBlob.sublist(2 + keyIdLength),
    type: KeyPairType.ed25519,
  );
  final isValid = await Ed25519().verify(
    await manifestDigest(documentBytes),
    signature:
        Signature(signatureBlob.sublist(2 + keyIdLength), publicKey: key),
  );
  if (!isValid) return reject(RejectionReason.badSignature);

  // Parse only after the signature is valid. This keeps untrusted network bytes
  // out of the JSON parser until they are authenticated.
  final Map<String, dynamic> json;
  try {
    final decoded = jsonDecode(utf8.decode(documentBytes));
    if (decoded is! Map<String, dynamic>) {
      return reject(RejectionReason.malformedDocument);
    }
    json = decoded;
  } on FormatException {
    return reject(RejectionReason.malformedDocument);
  }

  if (json['schema'] != 1 || json['kind'] != 'endpoints') {
    return reject(RejectionReason.unsupportedDocument);
  }
  if (json['product'] != expectedProduct) {
    return reject(RejectionReason.wrongProduct);
  }
  final serial = json['serial'];
  if (serial is! int || serial <= serialFloor) {
    return reject(RejectionReason.staleSerial);
  }

  final issuedAt = _timestamp(json['issued_at']);
  final expiresAt = _timestamp(json['expires_at']);
  if (issuedAt == null || expiresAt == null || !expiresAt.isAfter(issuedAt)) {
    return reject(RejectionReason.invalidTimestamp);
  }

  final currentTime = (now ?? DateTime.now()).toUtc();
  if (issuedAt.isAfter(currentTime.add(allowedFutureSkew))) {
    return reject(RejectionReason.notYetValid);
  }
  // A device clock that was moved backwards must not revive an expired
  // document, so the expiry floor is the later of "now" and `notBefore`.
  final expiryFloor =
      notBefore == null || currentTime.isAfter(notBefore.toUtc())
          ? currentTime
          : notBefore.toUtc();
  if (!expiresAt.isAfter(expiryFloor)) return reject(RejectionReason.expired);

  final api = _urlList(json['api'], allowPath: false);
  final site = _urlList(json['site'], allowPath: false);
  final download = _urlList(json['dl'], allowPath: true);
  if (api == null || api.isEmpty || site == null || download == null) {
    return reject(RejectionReason.invalidUrl);
  }
  if (api.first != primary) return reject(RejectionReason.primaryMismatch);

  return VerificationResult.accepted(
    EndpointManifest(
      serial: serial,
      issuedAt: issuedAt,
      expiresAt: expiresAt,
      api: List.unmodifiable(api),
      site: List.unmodifiable(site),
      dl: List.unmodifiable(download),
    ),
  );
}

DateTime? _timestamp(Object? value) {
  if (value is! String ||
      !RegExp(r'(Z|[+-][0-9]{2}:[0-9]{2})$').hasMatch(value)) {
    return null;
  }
  return DateTime.tryParse(value)?.toUtc();
}

List<String>? _urlList(Object? raw, {required bool allowPath}) {
  if (raw is! List) return null;
  final values = <String>[];
  for (final value in raw) {
    final checked = _checkedUrl(value, allowPath: allowPath);
    if (checked == null || values.contains(checked)) return null;
    values.add(checked);
  }
  return values;
}

/// Returns [raw] when it is a canonical HTTPS URL that follows the rules, and
/// null otherwise. Canonical means that it round-trips through [Uri] unchanged,
/// so spellings such as an upper-case host or a trailing slash on a base
/// address are rejected instead of being quietly rewritten.
String? _checkedUrl(Object? raw, {required bool allowPath}) {
  if (raw is! String || raw.isEmpty || raw.trim() != raw) return null;
  final uri = Uri.tryParse(raw);
  if (uri == null ||
      uri.scheme != 'https' ||
      uri.host.isEmpty ||
      uri.userInfo.isNotEmpty ||
      uri.hasQuery ||
      uri.hasFragment) {
    return null;
  }
  final normalized =
      allowPath ? uri.toString() : uri.replace(path: '').toString();
  return raw == normalized ? normalized : null;
}
