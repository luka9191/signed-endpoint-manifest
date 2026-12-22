/// Verification half of the package. This is what a client imports.
///
/// Signing and key handling live in `signing.dart`, so a client build does not
/// need to include them.
library;

export 'src/format.dart' show maxDocumentBytes;
export 'src/verify.dart'
    show
        EndpointManifest,
        RejectionReason,
        VerificationResult,
        verifyEndpointManifest;
