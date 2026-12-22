/// Signing half of the package, for the machine that holds the private key.
///
/// Do not import this library from a client that ships to users.
library;

export 'src/signing.dart'
    show
        SigningKey,
        decodeKeyFile,
        encodeKeyFile,
        generateSigningKey,
        signDocument;
