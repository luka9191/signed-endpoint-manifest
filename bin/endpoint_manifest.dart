import 'dart:io';

import 'package:signed_endpoint_manifest/src/cli.dart';

Future<void> main(List<String> args) async {
  exitCode = await runCli(args);
}
