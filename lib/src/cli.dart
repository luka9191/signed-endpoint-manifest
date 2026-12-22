import 'dart:io';
import 'dart:typed_data';

import '../signed_endpoint_manifest.dart';
import '../signing.dart';

/// Exit code for a document that was refused on rule grounds.
const int exitRefused = 1;

/// Exit code for bad usage and for file or key problems.
const int exitError = 2;

const Map<String, Set<String>> _optionsByCommand = {
  'keygen': {'--private', '--public'},
  'sign': {'--private', '--input', '--signature', '--primary-api', '--product'},
  'verify': {
    '--public',
    '--input',
    '--signature',
    '--primary-api',
    '--product',
    '--serial-floor',
    '--not-before',
    '--now',
  },
};

/// A document or signing request that the rules refuse.
class _Refusal implements Exception {
  _Refusal(this.message);
  final String message;
}

/// Runs the command line tool and returns its exit code.
///
/// [out], [err] and [clock] exist so tests can run the tool in-process.
Future<int> runCli(
  List<String> args, {
  StringSink? out,
  StringSink? err,
  DateTime Function()? clock,
}) async {
  final stdoutSink = out ?? stdout;
  final stderrSink = err ?? stderr;
  if (args.isEmpty || args.first == '--help' || args.first == '-h') {
    stdoutSink.write(_usage);
    return 0;
  }

  try {
    final command = args.first;
    final allowed = _optionsByCommand[command];
    if (allowed == null) throw FormatException('Unknown command: $command');
    final options = _parseOptions(args.skip(1).toList(), allowed);
    switch (command) {
      case 'keygen':
        await _keygen(options, stdoutSink);
      case 'sign':
        await _sign(options, stdoutSink, clock ?? DateTime.now);
      default:
        await _verify(options, stdoutSink);
    }
    return 0;
  } on _Refusal catch (refusal) {
    stderrSink.writeln('Refused: ${refusal.message}');
    return exitRefused;
  } on Object catch (error) {
    stderrSink.writeln('Error: $error');
    return exitError;
  }
}

Map<String, String> _parseOptions(List<String> args, Set<String> allowed) {
  final result = <String, String>{};
  for (var i = 0; i < args.length; i++) {
    final name = args[i];
    if (!name.startsWith('--') || i + 1 >= args.length) {
      throw FormatException('Expected an option followed by a value: $name');
    }
    if (!allowed.contains(name)) throw FormatException('Unknown option: $name');
    if (result.containsKey(name)) {
      throw FormatException('Repeated option: $name');
    }
    result[name] = args[++i];
  }
  return result;
}

String _required(Map<String, String> options, String name) {
  final value = options[name];
  if (value == null || value.isEmpty) throw FormatException('Missing $name');
  return value;
}

Future<void> _keygen(Map<String, String> options, StringSink out) async {
  final privatePath = _required(options, '--private');
  final publicPath = _required(options, '--public');
  if (_samePath(privatePath, publicPath)) {
    throw const FormatException('Private and public key paths must differ.');
  }
  for (final path in [privatePath, publicPath]) {
    if (await File(path).exists()) {
      throw FormatException('Refusing to overwrite $path');
    }
  }

  final key = await generateSigningKey();
  await _writeNewFile(
    privatePath,
    '${encodeKeyFile(key)}\n',
    privateFile: true,
  );
  try {
    await _writeNewFile(publicPath, '${key.publicKeyLine}\n');
  } catch (_) {
    try {
      await File(privatePath).delete();
    } on FileSystemException {
      // Nothing more to clean up.
    }
    rethrow;
  }
  out.writeln('Created a new signing key pair.');
  out.writeln('Public key ID: ${key.id}');
  out.writeln('Private key:   $privatePath');
  out.writeln('Public key:    $publicPath');
  out.writeln(
    'WARNING: the private key is stored unencrypted. Keep it offline, '
    'back it up securely, and never commit it.',
  );
  if (Platform.isWindows) {
    out.writeln(
      'Restrict access to the private key file in Windows file properties.',
    );
  }
}

Future<void> _sign(
  Map<String, String> options,
  StringSink out,
  DateTime Function() clock,
) async {
  final privatePath = _required(options, '--private');
  final inputPath = _required(options, '--input');
  final outputPath = _required(options, '--signature');
  final primaryText = _required(options, '--primary-api');
  final product = _required(options, '--product');

  final input = File(inputPath);
  if (!await input.exists()) {
    throw const FormatException('Input file does not exist.');
  }
  if (await File(outputPath).exists()) {
    throw FormatException('Refusing to overwrite $outputPath');
  }
  final Uri primary;
  try {
    primary = Uri.parse(primaryText);
  } on FormatException {
    throw const FormatException('--primary-api is not a valid URL.');
  }

  final key = await decodeKeyFile(await File(privatePath).readAsString());
  final bytes = await input.readAsBytes();

  // One signing run at a time per key: the serial is read, checked and
  // reserved while the lock is held.
  final release = await _acquireLock(privatePath);
  try {
    final serialFloor = await _readSerial(privatePath);
    final signature = await signDocument(key, bytes);
    final result = await verifyEndpointManifest(
      Uint8List.fromList(bytes),
      signature,
      publicKeyLine: key.publicKeyLine,
      primaryApi: primary,
      expectedProduct: product,
      serialFloor: serialFloor,
      now: clock(),
    );
    final manifest = result.manifest;
    if (manifest == null) {
      throw _Refusal(
        '${result.reason!.message} No signature was written and the serial '
        'counter is unchanged.',
      );
    }
    // Reserve the serial first. If writing the signature then fails, the
    // serial is skipped, which is safe; reusing one would not be.
    await _writeSerial(privatePath, manifest.serial);
    await _writeNewFile(outputPath, signature);
    out.writeln('Signature written to $outputPath');
    out.writeln('Key ID: ${key.id}');
    out.writeln('Serial: ${manifest.serial}');
    out.writeln('Expires: ${manifest.expiresAt.toIso8601String()}');
  } finally {
    await release();
  }
}

Future<void> _verify(Map<String, String> options, StringSink out) async {
  final publicPath = _required(options, '--public');
  final inputPath = _required(options, '--input');
  final signaturePath = _required(options, '--signature');
  final primaryText = _required(options, '--primary-api');
  final product = _required(options, '--product');

  final floor = int.tryParse(options['--serial-floor'] ?? '0');
  if (floor == null || floor < 0) {
    throw const FormatException(
      '--serial-floor must be a non-negative integer.',
    );
  }
  final notBefore = _optionalTimestamp(options, '--not-before');
  final now = _optionalTimestamp(options, '--now');
  final Uri primary;
  try {
    primary = Uri.parse(primaryText);
  } on FormatException {
    throw const FormatException('--primary-api is not a valid URL.');
  }

  final result = await verifyEndpointManifest(
    Uint8List.fromList(await File(inputPath).readAsBytes()),
    await File(signaturePath).readAsString(),
    publicKeyLine: (await File(publicPath).readAsString()).trim(),
    primaryApi: primary,
    expectedProduct: product,
    serialFloor: floor,
    notBefore: notBefore,
    now: now,
  );
  final manifest = result.manifest;
  if (manifest == null) {
    throw _Refusal('Document was rejected. ${result.reason!.message}');
  }
  out.writeln('Signature and document are valid.');
  out.writeln('Serial: ${manifest.serial}');
  out.writeln('API entries: ${manifest.api.length}');
  out.writeln('Expires: ${manifest.expiresAt.toIso8601String()}');
}

DateTime? _optionalTimestamp(Map<String, String> options, String name) {
  final text = options[name];
  if (text == null) return null;
  final parsed = DateTime.tryParse(text);
  if (parsed == null) {
    throw FormatException('$name must be an ISO 8601 timestamp.');
  }
  return parsed;
}

Future<int> _readSerial(String privatePath) async {
  final file = File('$privatePath.serial');
  if (!await file.exists()) return 0;
  final serial = int.tryParse((await file.readAsString()).trim());
  if (serial == null || serial < 0) {
    throw const FormatException('The saved serial counter is invalid.');
  }
  return serial;
}

Future<void> _writeSerial(String privatePath, int serial) async {
  final file = File('$privatePath.serial');
  final temp =
      File('${file.path}.${DateTime.now().microsecondsSinceEpoch}.tmp');
  await temp.writeAsString('$serial\n', flush: true);
  try {
    await temp.rename(file.path);
  } catch (_) {
    try {
      await temp.delete();
    } on FileSystemException {
      // Nothing more to clean up.
    }
    rethrow;
  }
}

/// Takes the signing lock next to the private key and returns its release
/// function. A crashed run can leave the lock file behind; the error message
/// tells the operator how to clear it.
Future<Future<void> Function()> _acquireLock(String privatePath) async {
  final lock = File('$privatePath.serial.lock');
  try {
    await lock.create(exclusive: true);
  } on FileSystemException {
    if (await lock.exists()) {
      throw FormatException(
        'Another signing run holds ${lock.path}. If no run is in progress, '
        'delete that file and try again.',
      );
    }
    rethrow;
  }
  return () async {
    try {
      await lock.delete();
    } on FileSystemException {
      // Already gone.
    }
  };
}

/// Creates [path] exclusively, so an existing file or symlink is never
/// replaced, and for a private file restricts it to the owner before any
/// secret is written.
Future<void> _writeNewFile(
  String path,
  String contents, {
  bool privateFile = false,
}) async {
  final file = File(path);
  await file.parent.create(recursive: true);
  try {
    await file.create(exclusive: true);
  } on FileSystemException {
    if (await file.exists()) {
      throw FormatException('Refusing to overwrite $path');
    }
    rethrow;
  }
  try {
    if (privateFile && !Platform.isWindows) {
      final result = await Process.run('chmod', <String>['600', file.path]);
      if (result.exitCode != 0) {
        throw FileSystemException(
          'Could not restrict private key permissions.',
          path,
        );
      }
    }
    await file.writeAsString(contents, flush: true);
  } catch (_) {
    try {
      await file.delete();
    } on FileSystemException {
      // Nothing more to clean up.
    }
    rethrow;
  }
}

bool _samePath(String a, String b) {
  var first = File(a).absolute.path;
  var second = File(b).absolute.path;
  // Windows and default macOS file systems ignore case.
  if (Platform.isWindows || Platform.isMacOS) {
    first = first.toLowerCase();
    second = second.toLowerCase();
  }
  return first == second;
}

const String _usage = '''
Signed endpoint manifest CLI

  endpoint_manifest keygen --private FILE --public FILE
  endpoint_manifest sign --private FILE --input JSON --signature FILE \\
      --primary-api HTTPS_URL --product NAME
  endpoint_manifest verify --public FILE --input JSON --signature FILE \\
      --primary-api HTTPS_URL --product NAME \\
      [--serial-floor N] [--not-before ISO8601] [--now ISO8601]

Run from a checkout as: dart run bin/endpoint_manifest.dart <command> ...

Exit codes: 0 success, 1 document or request refused, 2 usage or file error.
Key files are plain text. Keep the private key offline and out of source control.
''';
