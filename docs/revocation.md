# Revocation store

`security.RevocationStore` retains signed records separately from the keychain.
Configure it on `TrustConfig` with `SetRevocationStore` before starting clients.
There is no keychain fallback or migration of previously stored records.

| Method | Contract |
|---|---|
| `Insert(wire)` | Validate structure and atomically insert the original wire; return `true` only for a new record |
| `Get(recordName)` | Retrieve the original signed record by exact name |
| `List(prefix)` | Enumerate records under an NDN component prefix, without requiring certificates or private keys |
| `Check(cert)` | Bind the exact certificate name and public-key content to its effective record, or return `nil` |

The caller must authenticate and authorize records before insertion. Neither
`Insert` nor the `TrustConfig.InsertRevoke` delegate validates a signature or
application-specific publisher authority. The store does not know application
membership or naming conventions beyond the generic certificate/record format.

## Encoding and identity

Record content preserves Timestamp (`0xC9`), Reason (`0xCB`), PublicKeyHash (`0xCA`),
and optional NotBefore (`0xCD`). `ParseRecord` rejects missing or duplicate fields,
invalid field order or NNI lengths, malformed lengths, unknown critical fields,
and invalid hash lengths or numeric ranges. The public-key hash covers `cert.Content()`,
not the complete certificate wire.
Reason is an open uint8 value; reserved values within 0–255 remain encodable.
`RevokeCert` rejects reasons outside that range and negative freshness.

For certificate `/<identity>/KEY/<key-id>/<issuer>/v=<version>`, the deterministic
record name is `/<identity>/REVOKE/<key-id>/<issuer>/v=<version>/<issuer>`.
`CertNameFromRevocationRecordName` reconstructs the exact certificate version.
For full-name lookups, the helper accepts one terminal 32-byte implicit digest.
Signed certificate and revocation Data names must not contain implicit-digest
components, including inside their identity prefix.
Records do not apply to other versions merely because those certificates carry
the same public key. There are no hash-only aliases.

## Persistence and replay

`NewMemoryRevocationStore` is thread-safe but non-persistent.
`NewBadgerRevocationStore` accepts a caller-owned database dedicated to records.
Multiple store instances may share the same database handle, but its keyspace
must not be mixed with keychain data or other application data. Insertion
flushes the committed logs before acknowledgment when Badger's synchronous-write
option is disabled. Sync errors propagate, including on an identical replay.
An in-memory Badger database is
non-persistent.

`NewJsRevocationStore` awaits the backend defined in `revocation_store_js.ts`.
The JavaScript insert operation must atomically return `1` for a new record,
`0` for identical wire, or `-1` for a conflict, including across backend instances.
Run its Go methods in goroutines, not synchronous JavaScript callbacks.

An identical replay is a no-op. Different wire under an existing name returns
`ErrRevocationConflict`; the original record is immutable. The store retains a
record independently of when its target certificate is observed.

## Enforcement and failure behavior

`Check` propagates backend, malformed-record, name-binding, and public-key-hash
errors. These are not equivalent to an absent revocation. An optional NotBefore
exempts only certificate signature times strictly earlier than the cutoff.
Equal/later signature times, and certificates without a signature time, are
revoked. Record Timestamp does not implement latest-write-wins ordering.

With a configured store, `TrustConfig` checks certificates during validation,
including cache hits, and filters revoked certificates from signer selection.
Cached descendants are revalidated through their issuer chain, so a record
inserted by another store or trust instance can invalidate a cached chain.
CertList-derived anchors retain their authorization dependency and are not
treated as explicitly configured roots when revocation checking is enabled.
An explicit anchor is bound to the pinned key identity and public-key content,
not merely its key-name prefix. Another certificate version carrying the same
key material may establish that trust; its revocation is still checked by exact
presented certificate name. A different public key under the same name does not
inherit the anchor's authority. Missing, malformed, or unreadable pinned
evidence fails validation.
Cached CertLists retain their original signed wire and are reauthenticated
against the current anchor's public key. Parsed Data without signed wire is not
an authenticated cache shortcut. Fetched lists without signature-covered bytes
are rejected.
The public `PromoteAnchor` method remains an explicit trust decision by its
caller; it does not bypass checking that anchor's own revocation.
Signer selection validates the chain using only retained local evidence. With
a revocation store configured, missing issuer or CertList evidence, invalid
chains, and revocation storage errors return no signer; selection does not
fetch missing evidence from the network. The application must retain the
certificate chain required for its active signing credentials.
Selection checks current state but does not revoke a previously returned signer
object. An insertion concurrent with selection can follow its last check;
callers must not treat a cached signer as a lasting authorization decision.
Certificate evidence remains in storage; it is not deleted as a side effect of
revocation. Signers use the exact selected certificate version as KeyLocator.
Without a configured store, revocation checking is disabled and `InsertRevoke`
fails with a configuration error.

Storage tests cover memory, Badger reopen and shared-instance insertion, and
JavaScript promise rejection. Browser-backed tests must supply a real persistent
JavaScript backend; native Go tests do not exercise IndexedDB.
