import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:signed_endpoint_manifest/signed_endpoint_manifest.dart';
import 'package:signed_endpoint_manifest/signing.dart';
import 'package:test/test.dart';

import 'helpers.dart';

Future<void> expectRejected(
  Future<VerificationResult> result,
  RejectionReason reason,
) async {
  final r = await result;
  expect(r.isAccepted, isFalse, reason: 'expected $reason');
  expect(r.manifest, isNull);
  expect(r.reason, equals(reason));
}

void main() {
  group('accepting a valid document', () {
    test('returns the parsed manifest', () async {
      final signed = await signJson(manifestJson());
      final result = await verify(signed);
      expect(result.isAccepted, isTrue);
      expect(result.reason, isNull);
      final manifest = result.manifest!;
      expect(manifest.serial, equals(1));
      expect(manifest.issuedAt, equals(DateTime.utc(2026, 12, 21)));
      expect(manifest.expiresAt, equals(DateTime.utc(2027, 3, 21)));
      expect(
        manifest.api,
        equals(['https://api.example.test', 'https://api-backup.example.test']),
      );
      expect(manifest.site, equals(['https://www.example.test']));
      expect(manifest.dl, equals(['https://downloads.example.test/client/']));
    });

    test('returned lists cannot be modified', () async {
      final signed = await signJson(manifestJson());
      final manifest = (await verify(signed)).manifest!;
      expect(() => manifest.api.add('https://x.test'), throwsUnsupportedError);
    });

    test('accepts empty site and dl lists', () async {
      final signed = await signJson(
        manifestJson(overrides: {'site': <String>[], 'dl': <String>[]}),
      );
      expect((await verify(signed)).isAccepted, isTrue);
    });

    test('accepts a non-default port and a download path', () async {
      final signed = await signJson(
        manifestJson(overrides: {
          'api': ['https://api.example.test:8443'],
          'dl': ['https://dl.example.test/a/b/'],
        }),
      );
      final result = await verify(
        signed,
        primary: Uri.parse('https://api.example.test:8443'),
      );
      expect(result.isAccepted, isTrue);
    });

    test('accepts a trusted key line with surrounding whitespace', () async {
      final signed = await signJson(manifestJson());
      final result = await verify(
        signed,
        publicKeyLine: '  ${signed.key.publicKeyLine}\n',
      );
      expect(result.isAccepted, isTrue);
    });

    test('every rejection reason has a message', () {
      for (final reason in RejectionReason.values) {
        expect(reason.message.isEmpty, isFalse, reason: '$reason');
      }
    });
  });

  group('signature checks', () {
    test('a changed document byte is rejected', () async {
      final signed = await signJson(manifestJson());
      final bytes = Uint8List.fromList(signed.bytes)..[10] ^= 1;
      await expectRejected(
        verify(signed.copyWith(bytes: bytes)),
        RejectionReason.badSignature,
      );
    });

    test('appended whitespace is rejected', () async {
      final signed = await signJson(manifestJson());
      final bytes = Uint8List.fromList([...signed.bytes, 0x0a]);
      await expectRejected(
        verify(signed.copyWith(bytes: bytes)),
        RejectionReason.badSignature,
      );
    });

    test('a changed signature byte is rejected', () async {
      final signed = await signJson(manifestJson());
      final blob = base64.decode(signed.signature.split('\n')[1]);
      blob[blob.length - 1] ^= 1;
      await expectRejected(
        verify(signed.copyWith(signature: signatureFile(blob))),
        RejectionReason.badSignature,
      );
    });

    test('a different trusted key is rejected by key id', () async {
      final signed = await signJson(manifestJson());
      final other = await generateSigningKey();
      await expectRejected(
        verify(signed, publicKeyLine: other.publicKeyLine),
        RejectionReason.keyIdMismatch,
      );
    });

    test('a matching key id with different key bytes is rejected', () async {
      final signed = await signJson(manifestJson());
      final other = await generateSigningKey();
      final forged = base64.encode([
        ...'ED'.codeUnits,
        for (var i = 0; i < 8; i++)
          int.parse(signed.key.id.substring(i * 2, i * 2 + 2), radix: 16),
        ...other.publicKey,
      ]);
      await expectRejected(
        verify(signed, publicKeyLine: forged),
        RejectionReason.badSignature,
      );
    });

    test('a signature over the bare document bytes is rejected', () async {
      final bytes = utf8.encode(jsonEncode(manifestJson()));
      final signed = await signWithoutContext(bytes);
      await expectRejected(verify(signed), RejectionReason.badSignature);
    });

    test('a signature file with one line is malformed', () async {
      final signed = await signJson(manifestJson());
      await expectRejected(
        verify(signed.copyWith(signature: 'untrusted comment: x')),
        RejectionReason.malformedSignature,
      );
    });

    test('a signature that is not base64 is malformed', () async {
      final signed = await signJson(manifestJson());
      await expectRejected(
        verify(signed.copyWith(signature: 'untrusted comment: x\n%%%\n')),
        RejectionReason.malformedSignature,
      );
    });

    test('a signature of the wrong length is malformed', () async {
      final signed = await signJson(manifestJson());
      final blob = base64.decode(signed.signature.split('\n')[1]);
      await expectRejected(
        verify(signed.copyWith(signature: signatureFile(blob.sublist(1)))),
        RejectionReason.malformedSignature,
      );
    });

    test('an unknown signature tag is unsupported', () async {
      final signed = await signJson(manifestJson());
      final blob = base64.decode(signed.signature.split('\n')[1]);
      blob[0] = 0x58; // 'X'
      await expectRejected(
        verify(signed.copyWith(signature: signatureFile(blob))),
        RejectionReason.unsupportedAlgorithm,
      );
    });

    test('a public key that is not base64 is malformed', () async {
      final signed = await signJson(manifestJson());
      await expectRejected(
        verify(signed, publicKeyLine: '%%%'),
        RejectionReason.malformedPublicKey,
      );
    });

    test('a public key of the wrong length is malformed', () async {
      final signed = await signJson(manifestJson());
      await expectRejected(
        verify(signed, publicKeyLine: base64.encode([1, 2, 3])),
        RejectionReason.malformedPublicKey,
      );
    });

    test('an unknown public key tag is unsupported', () async {
      final signed = await signJson(manifestJson());
      final blob = base64.decode(signed.key.publicKeyLine);
      blob[0] = 0x58;
      await expectRejected(
        verify(signed, publicKeyLine: base64.encode(blob)),
        RejectionReason.unsupportedAlgorithm,
      );
    });
  });

  group('document size', () {
    test('an empty document is rejected', () async {
      final signed = await signJson(manifestJson());
      await expectRejected(
        verify(signed.copyWith(bytes: Uint8List(0))),
        RejectionReason.documentSize,
      );
    });

    test('a document over the limit is rejected', () async {
      final signed = await signJson(manifestJson());
      await expectRejected(
        verify(signed.copyWith(bytes: Uint8List(maxDocumentBytes + 1))),
        RejectionReason.documentSize,
      );
    });

    test('a document at the limit reaches the signature check', () async {
      final signed = await signJson(manifestJson());
      await expectRejected(
        verify(signed.copyWith(bytes: Uint8List(maxDocumentBytes))),
        RejectionReason.badSignature,
      );
    });
  });

  group('signed documents that are not manifests', () {
    test('invalid JSON', () async {
      final signed = await signBytes(utf8.encode('not json'));
      await expectRejected(verify(signed), RejectionReason.malformedDocument);
    });

    test('invalid UTF-8', () async {
      final signed = await signBytes([0xff, 0xfe, 0xfd]);
      await expectRejected(verify(signed), RejectionReason.malformedDocument);
    });

    test('a JSON array', () async {
      final signed = await signJson([1, 2, 3]);
      await expectRejected(verify(signed), RejectionReason.malformedDocument);
    });

    test('an unsupported schema', () async {
      final signed = await signJson(manifestJson(overrides: {'schema': 2}));
      await expectRejected(verify(signed), RejectionReason.unsupportedDocument);
    });

    test('an unsupported kind', () async {
      final signed = await signJson(manifestJson(overrides: {'kind': 'x'}));
      await expectRejected(verify(signed), RejectionReason.unsupportedDocument);
    });

    test('a missing schema', () async {
      final signed = await signJson(manifestJson(remove: ['schema']));
      await expectRejected(verify(signed), RejectionReason.unsupportedDocument);
    });
  });

  group('product and caller arguments', () {
    test('a different product is rejected', () async {
      final signed = await signJson(manifestJson());
      await expectRejected(
        verify(signed, expectedProduct: 'other-service'),
        RejectionReason.wrongProduct,
      );
    });

    test('an empty expected product is invalid', () async {
      final signed = await signJson(manifestJson());
      await expectRejected(
        verify(signed, expectedProduct: ''),
        RejectionReason.invalidArguments,
      );
    });

    test('a negative serial floor is invalid', () async {
      final signed = await signJson(manifestJson());
      await expectRejected(
        verify(signed, serialFloor: -1),
        RejectionReason.invalidArguments,
      );
    });

    test('a negative skew allowance is invalid', () async {
      final signed = await signJson(manifestJson());
      await expectRejected(
        verify(signed, allowedFutureSkew: const Duration(seconds: -1)),
        RejectionReason.invalidArguments,
      );
    });

    test('a primary address with a path is invalid', () async {
      final signed = await signJson(manifestJson());
      await expectRejected(
        verify(signed, primary: Uri.parse('https://api.example.test/v1')),
        RejectionReason.invalidArguments,
      );
    });

    test('a primary address over http is invalid', () async {
      final signed = await signJson(manifestJson());
      await expectRejected(
        verify(signed, primary: Uri.parse('http://api.example.test')),
        RejectionReason.invalidArguments,
      );
    });

    test('the first api entry must be the compiled primary', () async {
      final signed = await signJson(manifestJson());
      await expectRejected(
        verify(signed, primary: Uri.parse('https://api-backup.example.test')),
        RejectionReason.primaryMismatch,
      );
    });

    test('a primary that is listed second is rejected', () async {
      final signed = await signJson(
        manifestJson(overrides: {
          'api': [
            'https://api-backup.example.test',
            'https://api.example.test'
          ],
        }),
      );
      await expectRejected(verify(signed), RejectionReason.primaryMismatch);
    });
  });

  group('serial numbers', () {
    test('a serial equal to the floor is stale', () async {
      final signed = await signJson(manifestJson(overrides: {'serial': 5}));
      await expectRejected(
        verify(signed, serialFloor: 5),
        RejectionReason.staleSerial,
      );
    });

    test('a serial below the floor is stale', () async {
      final signed = await signJson(manifestJson(overrides: {'serial': 4}));
      await expectRejected(
        verify(signed, serialFloor: 5),
        RejectionReason.staleSerial,
      );
    });

    test('a serial one above the floor is accepted', () async {
      final signed = await signJson(manifestJson(overrides: {'serial': 6}));
      expect((await verify(signed, serialFloor: 5)).isAccepted, isTrue);
    });

    for (final entry in <String, Object?>{
      'a string': '7',
      'a fraction': 1.5,
      'null': null,
      'a boolean': true,
    }.entries) {
      test('${entry.key} is not a valid serial', () async {
        final signed =
            await signJson(manifestJson(overrides: {'serial': entry.value}));
        await expectRejected(verify(signed), RejectionReason.staleSerial);
      });
    }

    test('a missing serial is not valid', () async {
      final signed = await signJson(manifestJson(remove: ['serial']));
      await expectRejected(verify(signed), RejectionReason.staleSerial);
    });
  });

  group('timestamps and expiry', () {
    test('a timestamp without a zone is invalid', () async {
      final signed = await signJson(
        manifestJson(overrides: {'issued_at': '2026-12-21T00:00:00'}),
      );
      await expectRejected(verify(signed), RejectionReason.invalidTimestamp);
    });

    test('a date without a time is invalid', () async {
      final signed = await signJson(
        manifestJson(overrides: {'expires_at': '2027-03-21'}),
      );
      await expectRejected(verify(signed), RejectionReason.invalidTimestamp);
    });

    test('a timestamp that is not a string is invalid', () async {
      final signed = await signJson(
        manifestJson(overrides: {'issued_at': 1766275200}),
      );
      await expectRejected(verify(signed), RejectionReason.invalidTimestamp);
    });

    test('a missing timestamp is invalid', () async {
      final signed = await signJson(manifestJson(remove: ['expires_at']));
      await expectRejected(verify(signed), RejectionReason.invalidTimestamp);
    });

    test('expiry before issue time is invalid', () async {
      final signed = await signJson(
        manifestJson(overrides: {
          'issued_at': '2026-12-21T00:00:00Z',
          'expires_at': '2026-12-20T00:00:00Z',
        }),
      );
      await expectRejected(verify(signed), RejectionReason.invalidTimestamp);
    });

    test('expiry equal to issue time is invalid', () async {
      final signed = await signJson(
        manifestJson(overrides: {
          'issued_at': '2026-12-21T00:00:00Z',
          'expires_at': '2026-12-21T00:00:00Z',
        }),
      );
      await expectRejected(verify(signed), RejectionReason.invalidTimestamp);
    });

    test('offsets are converted to UTC', () async {
      final signed = await signJson(
        manifestJson(overrides: {'issued_at': '2026-12-21T09:00:00+09:00'}),
      );
      final manifest = (await verify(signed)).manifest!;
      expect(manifest.issuedAt, equals(DateTime.utc(2026, 12, 21)));
    });

    test('a document is expired once the expiry time is reached', () async {
      final signed = await signJson(manifestJson());
      await expectRejected(
        verify(signed, now: DateTime.utc(2027, 3, 21)),
        RejectionReason.expired,
      );
      expect(
        (await verify(signed, now: DateTime.utc(2027, 3, 20, 23, 59, 59)))
            .isAccepted,
        isTrue,
      );
    });

    test('issue time up to the skew limit is accepted', () async {
      final signed = await signJson(
        manifestJson(overrides: {'issued_at': '2026-12-21T12:05:00Z'}),
      );
      expect((await verify(signed)).isAccepted, isTrue);
    });

    test('issue time beyond the skew limit is rejected', () async {
      final signed = await signJson(
        manifestJson(overrides: {'issued_at': '2026-12-21T12:05:01Z'}),
      );
      await expectRejected(verify(signed), RejectionReason.notYetValid);
    });

    test('moving the clock back revives an expired document without notBefore',
        () async {
      final signed = await signJson(
        manifestJson(overrides: {
          'issued_at': '2026-01-01T00:00:00Z',
          'expires_at': '2026-06-01T00:00:00Z',
        }),
      );
      // Documents the weakness that notBefore exists to close.
      final rolledBack = DateTime.utc(2026, 3);
      expect((await verify(signed, now: rolledBack)).isAccepted, isTrue);
    });

    test('notBefore stops a rolled-back clock from reviving a document',
        () async {
      final signed = await signJson(
        manifestJson(overrides: {
          'issued_at': '2026-01-01T00:00:00Z',
          'expires_at': '2026-06-01T00:00:00Z',
        }),
      );
      final rolledBack = DateTime.utc(2026, 3);
      await expectRejected(
        verify(signed, now: rolledBack, notBefore: DateTime.utc(2026, 12, 21)),
        RejectionReason.expired,
      );
    });

    test('a notBefore in the past does not shorten validity', () async {
      final signed = await signJson(manifestJson());
      final result = await verify(signed, notBefore: DateTime.utc(2026));
      expect(result.isAccepted, isTrue);
    });
  });

  group('URL rules', () {
    final badUrls = <String, String>{
      'http scheme': 'http://api2.example.test',
      'trailing slash': 'https://api2.example.test/',
      'a path': 'https://api2.example.test/v1',
      'credentials': 'https://user:pw@api2.example.test',
      'a query': 'https://api2.example.test?x=1',
      'a fragment': 'https://api2.example.test#top',
      'an upper-case host': 'https://API2.example.test',
      'leading whitespace': ' https://api2.example.test',
      'trailing whitespace': 'https://api2.example.test ',
      'an empty string': '',
      'an empty host': 'https://',
      'no scheme': 'api2.example.test',
      'an explicit default port': 'https://api2.example.test:443',
    };
    for (final entry in badUrls.entries) {
      test('api entry with ${entry.key} is rejected', () async {
        final signed = await signJson(
          manifestJson(overrides: {
            'api': ['https://api.example.test', entry.value],
          }),
        );
        await expectRejected(verify(signed), RejectionReason.invalidUrl);
      });
      test('site entry with ${entry.key} is rejected', () async {
        final signed = await signJson(
          manifestJson(overrides: {
            'site': [entry.value],
          }),
        );
        await expectRejected(verify(signed), RejectionReason.invalidUrl);
      });
    }

    test('a non-string url entry is rejected', () async {
      final signed = await signJson(
        manifestJson(overrides: {
          'api': ['https://api.example.test', 42],
        }),
      );
      await expectRejected(verify(signed), RejectionReason.invalidUrl);
    });

    test('a duplicate api entry is rejected', () async {
      final signed = await signJson(
        manifestJson(overrides: {
          'api': ['https://api.example.test', 'https://api.example.test'],
        }),
      );
      await expectRejected(verify(signed), RejectionReason.invalidUrl);
    });

    test('an empty api list is rejected', () async {
      final signed =
          await signJson(manifestJson(overrides: {'api': <String>[]}));
      await expectRejected(verify(signed), RejectionReason.invalidUrl);
    });

    test('an api value that is not a list is rejected', () async {
      final signed = await signJson(
        manifestJson(overrides: {'api': 'https://api.example.test'}),
      );
      await expectRejected(verify(signed), RejectionReason.invalidUrl);
    });

    test('a missing site list is rejected', () async {
      final signed = await signJson(manifestJson(remove: ['site']));
      await expectRejected(verify(signed), RejectionReason.invalidUrl);
    });

    test('a download entry with a query is rejected', () async {
      final signed = await signJson(
        manifestJson(overrides: {
          'dl': ['https://dl.example.test/a?x=1'],
        }),
      );
      await expectRejected(verify(signed), RejectionReason.invalidUrl);
    });

    test('a download entry over http is rejected', () async {
      final signed = await signJson(
        manifestJson(overrides: {
          'dl': ['http://dl.example.test/a'],
        }),
      );
      await expectRejected(verify(signed), RejectionReason.invalidUrl);
    });
  });

  test('the bundled example signs and verifies', () async {
    final bytes = await File('examples/endpoints.json').readAsBytes();
    final signed = await signBytes(bytes);
    final result = await verify(signed, now: DateTime.utc(2026, 12, 21, 12));
    expect(result.isAccepted, isTrue);
  });
}
