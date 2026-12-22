# Format and operating notes

## Document

The verifier authenticates the exact UTF-8 bytes of the JSON file. Do not parse
and re-serialize it between signing and verification, and keep line endings
fixed (this repository sets `eol=lf` in `.gitattributes` for that reason).

Required fields:

- `schema`: integer `1`
- `kind`: `endpoints`
- `product`: the exact product identifier expected by the client
- `serial`: integer greater than the client's stored serial floor
- `issued_at`, `expires_at`: ISO 8601 timestamps with `Z` or an explicit offset
- `api`: non-empty list of HTTPS bases, with the client's compiled primary first
- `site`: list of HTTPS bases; it may be empty
- `dl`: list of HTTPS URLs; paths are allowed and the list may be empty

### URL rules

Every entry must be written in canonical form: it must come back unchanged after
being parsed and printed again. In practice:

- HTTPS only; no credentials, query string or fragment.
- A lower-case host and no explicit default port (`:443`).
- No leading or trailing whitespace, and no duplicates within a list.
- `api` and `site` entries are bare origins with **no path at all**. A trailing
  `/` is rejected, so write `https://api.example.test`, not
  `https://api.example.test/`. The same applies to the primary address passed to
  the verifier.
- `dl` entries may have a path.

One invalid entry rejects the whole document. Correct it and sign again.

### Time rules

- `expires_at` must be later than `issued_at`.
- A document issued more than five minutes in the future is rejected.
- A document is expired once the current time reaches `expires_at`. The check
  uses the later of the current time and the caller's `notBefore` value. A client
  should persist the maximum `issued_at` it has accepted and pass it back as
  `notBefore`, so moving the device clock backwards cannot revive an expired
  document.

## Signature envelope

The signature file has two lines. The first is an informational comment that is
never trusted. The second is base64 data:

```
ED | 8-byte key ID | 64-byte Ed25519 signature
```

The signature covers this digest:

```
BLAKE2b-512( "signed-endpoint-manifest/v1" || 0x00 || document bytes )
```

The context prefix separates this format from other uses of the key: a signature
made over the bare document bytes does not verify here, and the other way round.
Changing the prefix changes the wire format. Even so, use a dedicated key and do
not reuse it for software updates or another document type.

`ED` identifies this package's pre-hashed signing mode. The key ID selects a
candidate key; it is not a trust check. The Ed25519 verification against the
configured public key is the trust check.

A public key is one base64 line containing:

```
ED | 8-byte key ID | 32-byte Ed25519 public key
```

This format is specific to this package. It does not claim compatibility with
minisign or other signature tools.

## Client state

Persist the serial floor and the maximum accepted issue time atomically with the
document. A fresh install or cleared app storage loses that replay history. Keep
compiled fallback addresses in the client release as well: a downloaded document
cannot help a client that cannot reach any carrier for its first copy.

## Key handling and the signing tool

The CLI creates a plaintext JSON private key. It can also read an `ED` key
envelope (`alg`, `key_id`, `private`, `public`). Both layouts hold the private
seed in plaintext; the tool does not offer passphrase protection.

- **Creation.** Files are created exclusively, so an existing file or symlink is
  never replaced. On Unix-like systems the private key file is restricted to its
  owner (`0600`) *before* the seed is written. On Windows, restrict the file
  through the operating system's file permissions.
- **Serial counter.** `sign` keeps the last reserved serial in
  `<private key>.serial` and reserves it before writing the signature, so a
  failure skips a serial and never reuses one.
- **Lock.** `sign` holds `<private key>.serial.lock` while it reads, checks and
  reserves the serial, so two runs cannot reserve the same number. If a run is
  killed, the lock file can remain; delete it once you are sure no run is in
  progress. The error message says so.
- **Moving the key.** Carry the `.serial` file with it. The counter prevents
  accidental reuse on one signing workstation; it is not a security boundary.
- **Exposure.** If the key is exposed, assume an attacker can sign endpoint lists
  until clients ship with a new trust key.

Store an offline backup of the key and its `.serial` file.
