import 'dart:convert';

import 'package:signed_endpoint_manifest/signed_endpoint_manifest.dart';
import 'package:signed_endpoint_manifest/signing.dart';
import 'package:test/test.dart';

import 'helpers.dart';

void main() {
  group('generateSigningKey', () {
    test('produces a 16-hex-character id and 32-byte keys', () async {
      final key = await generateSigningKey();
      expect(RegExp(r'^[0-9a-f]{16}$').hasMatch(key.id), isTrue);
      expect(key.privateSeed, hasLength(32));
      expect(key.publicKey, hasLength(32));
    });

    test('public key line is tag, key id and key', () async {
      final key = await generateSigningKey();
      final blob = base64.decode(key.publicKeyLine);
      expect(blob, hasLength(42));
      expect(String.fromCharCodes(blob.sublist(0, 2)), equals('ED'));
      expect(blob.sublist(10), equals(key.publicKey));
    });

    test('two keys differ', () async {
      final a = await generateSigningKey();
      final b = await generateSigningKey();
      expect(a.id == b.id && a.publicKey.join() == b.publicKey.join(), isFalse);
    });
  });

  group('key files', () {
    test('round trip through encode and decode', () async {
      final key = await generateSigningKey();
      final decoded = await decodeKeyFile(encodeKeyFile(key));
      expect(decoded.id, equals(key.id));
      expect(decoded.privateSeed, equals(key.privateSeed));
      expect(decoded.publicKey, equals(key.publicKey));
    });

    test('the ED envelope layout is accepted', () async {
      final key = await generateSigningKey();
      final envelope = jsonEncode({
        'alg': 'ED',
        'key_id': key.id,
        'private': base64.encode(key.privateSeed),
        'public': base64.encode(key.publicKey),
      });
      final decoded = await decodeKeyFile(envelope);
      expect(decoded.id, equals(key.id));
      expect(decoded.publicKeyLine, equals(key.publicKeyLine));
    });

    test('a key signed with a decoded key verifies', () async {
      final key = await generateSigningKey();
      final decoded = await decodeKeyFile(encodeKeyFile(key));
      final signed = await signJson(manifestJson(), key: decoded);
      expect(
          (await verify(signed, publicKeyLine: key.publicKeyLine)).isAccepted,
          isTrue);
    });

    Map<String, Object?> valid(dynamic key) =>
        (jsonDecode(encodeKeyFile(key as SigningKey)) as Map<String, dynamic>)
            .cast<String, Object?>();

    test('a public key that does not match the seed is rejected', () async {
      final key = await generateSigningKey();
      final other = await generateSigningKey();
      final json = valid(key)..['public_key'] = base64.encode(other.publicKey);
      await expectLater(decodeKeyFile(jsonEncode(json)), throwsFormatException);
    });

    test('a seed of the wrong length is rejected', () async {
      final key = await generateSigningKey();
      final json = valid(key)..['private_seed'] = base64.encode([1, 2, 3]);
      await expectLater(decodeKeyFile(jsonEncode(json)), throwsFormatException);
    });

    test('a malformed key id is rejected', () async {
      final key = await generateSigningKey();
      final json = valid(key)..['key_id'] = 'xyz';
      await expectLater(decodeKeyFile(jsonEncode(json)), throwsFormatException);
    });

    test('bad base64 is reported as a format problem', () async {
      final key = await generateSigningKey();
      final json = valid(key)..['private_seed'] = '%%%';
      await expectLater(decodeKeyFile(jsonEncode(json)), throwsFormatException);
    });

    test('a missing field is rejected', () async {
      final key = await generateSigningKey();
      final json = valid(key)..remove('key_id');
      await expectLater(decodeKeyFile(jsonEncode(json)), throwsFormatException);
    });

    test('text that is not JSON is rejected', () async {
      await expectLater(decodeKeyFile('nope'), throwsFormatException);
    });

    test('JSON that is not an object is rejected', () async {
      await expectLater(decodeKeyFile('[1]'), throwsFormatException);
    });
  });

  group('signDocument', () {
    test('writes an untrusted comment line and a base64 line', () async {
      final key = await generateSigningKey();
      final text = await signDocument(key, utf8.encode('{}'));
      final lines = text.trimRight().split('\n');
      expect(lines, hasLength(2));
      expect(lines[0].startsWith('untrusted comment: '), isTrue);
      expect(base64.decode(lines[1]), hasLength(74));
    });

    test('is deterministic for a key and document', () async {
      final key = await generateSigningKey();
      final first = await signDocument(key, utf8.encode('{}'));
      final second = await signDocument(key, utf8.encode('{}'));
      expect(first, equals(second));
    });

    test('rejects an empty document', () async {
      final key = await generateSigningKey();
      await expectLater(signDocument(key, <int>[]), throwsFormatException);
    });

    test('rejects a document over the size limit', () async {
      final key = await generateSigningKey();
      await expectLater(
        signDocument(key, List<int>.filled(maxDocumentBytes + 1, 0x20)),
        throwsFormatException,
      );
    });

    test('rejects a key whose halves do not match', () async {
      final a = await generateSigningKey();
      final b = await generateSigningKey();
      final broken = SigningKey(
        id: a.id,
        privateSeed: a.privateSeed,
        publicKey: b.publicKey,
      );
      await expectLater(
        signDocument(broken, utf8.encode('{}')),
        throwsFormatException,
      );
    });
  });
}
