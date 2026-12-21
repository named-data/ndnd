# Signature-time validation

`TrustConfigValidateArgs.UseSignatureTime` validates each packet's signature time
against the signing certificate's inclusive validity interval. A missing signature
time or validity bound fails validation. The check applies to currently valid
signers as well as expired signers: an out-of-window timestamp is not accepted
merely because the certificate is valid now.

The option is also available through `ValidateExtArgs`, `ConsumeExtArgs`, SVS,
and the latest/history snapshot consumers. Each recursive certificate or
cross-schema validation keeps the same option. Without it, current-time validity
checks remain in effect. `IgnoreValidity` overrides validity checks; it does not
disable signature or trust-schema validation.

Fetched and cached CertLists must also carry a signature timestamp within their
authorizing anchor's inclusive validity interval. A missing timestamp fails
validation.

A self-signed root validated in this mode must also carry a signature time
inside its own validity interval. A certificate signed by another certificate is
checked against that issuer's interval, not its own future activation interval.
Explicitly pinned roots remain a caller trust decision; payload timestamps are
checked against the pinned root's validity interval.

Signed Data created by `Spec.MakeData` receives a signature timestamp by default.
An explicit `DataConfig.SigTime` is preserved, and encoding does not mutate the
caller's configuration. Unsigned Data remains unsigned.

This supports verifying retained publications after a signer expires. It does
not establish a trusted wall-clock timestamp, prevent a key holder from
backdating a packet, or provide replay protection. Applications must choose
freshness, authorization, and revocation policy separately.

`ValidateSigTime(data, cert)` exposes the interval check without authenticating
either packet. Callers still need ordinary signature and chain validation.
