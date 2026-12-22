import 'dart:convert';
import 'dart:io';

import 'package:signed_endpoint_manifest/src/cli.dart';
import 'package:test/test.dart';

import 'helpers.dart';

class Outcome {
  Outcome(this.code, this.out, this.err);
  final int code;
  final String out;
  final String err;
}

late Directory dir;

String p(String name) => '${dir.path}${Platform.pathSeparator}$name';

Future<Outcome> run(List<String> args, {DateTime? now}) async {
  final out = StringBuffer();
  final err = StringBuffer();
  final code = await runCli(
    args,
    out: out,
    err: err,
    clock: () => now ?? fixedNow,
  );
  return Outcome(code, out.toString(), err.toString());
}

List<String> keygenArgs() =>
    ['keygen', '--private', p('k.json'), '--public', p('k.pub')];

List<String> signArgs({String doc = 'doc.json', String sig = 'doc.sig'}) => [
      'sign',
      '--private',
      p('k.json'),
      '--input',
      p(doc),
      '--signature',
      p(sig),
      '--primary-api',
      'https://api.example.test',
      '--product',
      product,
    ];

List<String> verifyArgs({
  String doc = 'doc.json',
  String sig = 'doc.sig',
  List<String> extra = const [],
}) =>
    [
      'verify',
      '--public',
      p('k.pub'),
      '--input',
      p(doc),
      '--signature',
      p(sig),
      '--primary-api',
      'https://api.example.test',
      '--product',
      product,
      ...extra,
    ];

void writeDoc(Map<String, Object?> json, {String name = 'doc.json'}) =>
    File(p(name)).writeAsStringSync(jsonEncode(json));

void main() {
  setUp(() => dir = Directory.systemTemp.createTempSync('manifest_cli_'));
  tearDown(() => dir.deleteSync(recursive: true));

  group('keygen', () {
    test('creates both key files and warns about the private key', () async {
      final r = await run(keygenArgs());
      expect(r.code, equals(0));
      expect(File(p('k.json')).existsSync(), isTrue);
      expect(File(p('k.pub')).existsSync(), isTrue);
      expect(r.out.contains('unencrypted'), isTrue);
    });

    test('creates the private key readable by its owner only', () async {
      await run(keygenArgs());
      // 0o600 == 384.
      expect(File(p('k.json')).statSync().mode & 511, equals(384));
    }, skip: Platform.isWindows);

    test('refuses to overwrite an existing private key', () async {
      File(p('k.json')).writeAsStringSync('keep me');
      final r = await run(keygenArgs());
      expect(r.code, equals(exitError));
      expect(r.err.contains('Refusing to overwrite'), isTrue);
      expect(File(p('k.json')).readAsStringSync(), equals('keep me'));
      expect(File(p('k.pub')).existsSync(), isFalse);
    });

    test('refuses an existing public key and creates no private key', () async {
      File(p('k.pub')).writeAsStringSync('keep me');
      final r = await run(keygenArgs());
      expect(r.code, equals(exitError));
      expect(File(p('k.pub')).readAsStringSync(), equals('keep me'));
      expect(File(p('k.json')).existsSync(), isFalse);
    });

    test('refuses identical private and public paths', () async {
      final r = await run(
        ['keygen', '--private', p('k.json'), '--public', p('k.json')],
      );
      expect(r.code, equals(exitError));
      expect(File(p('k.json')).existsSync(), isFalse);
    });

    test('creates missing parent directories', () async {
      final r = await run([
        'keygen',
        '--private',
        p('nested/keys/k.json'),
        '--public',
        p('nested/keys/k.pub'),
      ]);
      expect(r.code, equals(0));
      expect(File(p('nested/keys/k.json')).existsSync(), isTrue);
    });
  });

  group('sign and verify', () {
    setUp(() async {
      await run(keygenArgs());
      writeDoc(manifestJson());
    });

    test('sign writes a signature and the serial counter', () async {
      final r = await run(signArgs());
      expect(r.code, equals(0), reason: r.err);
      expect(File(p('doc.sig')).existsSync(), isTrue);
      expect(File(p('k.json.serial')).readAsStringSync().trim(), equals('1'));
      expect(r.out.contains('Serial: 1'), isTrue);
    });

    test('the signature verifies with the public key', () async {
      await run(signArgs());
      final r = await run(verifyArgs());
      expect(r.code, equals(0), reason: r.err);
      expect(r.out.contains('Signature and document are valid.'), isTrue);
    });

    test('verify refuses a serial at or below the floor', () async {
      await run(signArgs());
      final r = await run(verifyArgs(extra: ['--serial-floor', '1']));
      expect(r.code, equals(exitRefused));
      expect(r.err.contains('serial'), isTrue);
    });

    test('verify refuses a tampered document and says why', () async {
      await run(signArgs());
      writeDoc(manifestJson(overrides: {'serial': 2}));
      final r = await run(verifyArgs());
      expect(r.code, equals(exitRefused));
      expect(r.err.contains('does not match'), isTrue);
    });

    test('verify refuses an expired document with --now', () async {
      await run(signArgs());
      final r = await run(verifyArgs(extra: ['--now', '2027-04-01T00:00:00Z']));
      expect(r.code, equals(exitRefused));
      expect(r.err.contains('expired'), isTrue);
    });

    test('verify refuses when --not-before is after the expiry', () async {
      await run(signArgs());
      final r = await run(
        verifyArgs(extra: ['--not-before', '2027-04-01T00:00:00Z']),
      );
      expect(r.code, equals(exitRefused));
    });

    test('signing the same serial again is refused', () async {
      await run(signArgs());
      final r = await run(signArgs(sig: 'second.sig'));
      expect(r.code, equals(exitRefused));
      expect(File(p('second.sig')).existsSync(), isFalse);
      expect(File(p('k.json.serial')).readAsStringSync().trim(), equals('1'));
    });

    test('a higher serial can be signed after the first', () async {
      await run(signArgs());
      writeDoc(manifestJson(overrides: {'serial': 2}));
      final r = await run(signArgs(sig: 'second.sig'));
      expect(r.code, equals(0), reason: r.err);
      expect(File(p('k.json.serial')).readAsStringSync().trim(), equals('2'));
    });

    test('an existing signature file is never overwritten', () async {
      File(p('doc.sig')).writeAsStringSync('keep me');
      final r = await run(signArgs());
      expect(r.code, equals(exitError));
      expect(File(p('doc.sig')).readAsStringSync(), equals('keep me'));
      expect(File(p('k.json.serial')).existsSync(), isFalse);
    });

    test('a document that fails the rules gets no signature and no serial',
        () async {
      writeDoc(manifestJson(overrides: {'product': 'someone-else'}));
      final r = await run(signArgs());
      expect(r.code, equals(exitRefused));
      expect(r.err.contains('different product'), isTrue);
      expect(File(p('doc.sig')).existsSync(), isFalse);
      expect(File(p('k.json.serial')).existsSync(), isFalse);
    });

    test('a document issued in the future is refused', () async {
      final r = await run(signArgs(), now: DateTime.utc(2026, 12, 20));
      expect(r.code, equals(exitRefused));
      expect(File(p('doc.sig')).existsSync(), isFalse);
    });

    test('a leftover lock file blocks signing and explains how to clear it',
        () async {
      File(p('k.json.serial.lock')).writeAsStringSync('');
      final r = await run(signArgs());
      expect(r.code, equals(exitError));
      expect(r.err.contains('k.json.serial.lock'), isTrue);
      expect(File(p('doc.sig')).existsSync(), isFalse);
      expect(File(p('k.json.serial.lock')).existsSync(), isTrue);
    });

    test('the lock is released after success and after a refusal', () async {
      await run(signArgs());
      expect(File(p('k.json.serial.lock')).existsSync(), isFalse);
      await run(signArgs(sig: 'again.sig')); // refused: stale serial
      expect(File(p('k.json.serial.lock')).existsSync(), isFalse);
    });

    test('a corrupt serial file stops signing', () async {
      File(p('k.json.serial')).writeAsStringSync('banana');
      final r = await run(signArgs());
      expect(r.code, equals(exitError));
      expect(File(p('doc.sig')).existsSync(), isFalse);
    });

    test('a missing input file is a usage error', () async {
      final r = await run(signArgs(doc: 'missing.json'));
      expect(r.code, equals(exitError));
    });

    test('a missing key file is a usage error', () async {
      File(p('k.json')).deleteSync();
      final r = await run(signArgs());
      expect(r.code, equals(exitError));
    });
  });

  group('option handling', () {
    test('no arguments and --help print usage', () async {
      for (final args in [
        <String>[],
        ['--help']
      ]) {
        final r = await run(args);
        expect(r.code, equals(0));
        expect(r.out.contains('keygen'), isTrue);
      }
    });

    test('an unknown command is an error', () async {
      final r = await run(['frobnicate']);
      expect(r.code, equals(exitError));
      expect(r.err.contains('Unknown command'), isTrue);
    });

    test('a misspelled option is an error, never ignored', () async {
      await run(keygenArgs());
      writeDoc(manifestJson());
      final r = await run(verifyArgs(extra: ['--serial-flor', '99']));
      expect(r.code, equals(exitError));
      expect(r.err.contains('--serial-flor'), isTrue);
    });

    test('an option from another command is an error', () async {
      final r = await run([...keygenArgs(), '--product', 'x']);
      expect(r.code, equals(exitError));
    });

    test('a repeated option is an error', () async {
      final r = await run([...keygenArgs(), '--private', p('other.json')]);
      expect(r.code, equals(exitError));
      expect(r.err.contains('Repeated option'), isTrue);
    });

    test('a missing value is an error', () async {
      final r = await run(['keygen', '--private']);
      expect(r.code, equals(exitError));
    });

    test('a missing required option is an error', () async {
      final r = await run(['keygen', '--private', p('k.json')]);
      expect(r.code, equals(exitError));
      expect(r.err.contains('Missing --public'), isTrue);
    });

    test('a non-numeric serial floor is an error', () async {
      final r = await run(verifyArgs(extra: ['--serial-floor', 'abc']));
      expect(r.code, equals(exitError));
    });

    test('a negative serial floor is an error', () async {
      final r = await run(verifyArgs(extra: ['--serial-floor', '-1']));
      expect(r.code, equals(exitError));
    });

    test('a malformed --now is an error', () async {
      final r = await run(verifyArgs(extra: ['--now', 'yesterday']));
      expect(r.code, equals(exitError));
    });
  });
}
