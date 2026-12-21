package security

import (
	"bytes"
	"fmt"
	"sync"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/log"
	"github.com/named-data/ndnd/std/ndn"
	spec "github.com/named-data/ndnd/std/ndn/spec_2022"
	revocationtlv "github.com/named-data/ndnd/std/security/revocation_tlv"
	"github.com/named-data/ndnd/std/security/signer"
	"github.com/named-data/ndnd/std/security/trust_schema"
	"github.com/named-data/ndnd/std/types/optional"
	"github.com/named-data/ndnd/std/utils"
)

// TrustConfig is the configuration of the trust module.
type TrustConfig struct {
	// mutex is the lock for keychain.
	mutex sync.RWMutex
	// keychain is the keychain.
	keychain ndn.KeyChain
	// revocations is separate from certificate and private-key storage.
	revocations RevocationStore
	// schema is the trust schema.
	schema ndn.TrustSchema
	// roots are the full names of the trust anchors.
	roots []enc.Name
	// learnedRoots were authorized through CertLists, not explicitly trusted.
	learnedRoots []enc.Name

	// certCache is the certificate memcache.
	// Everything in here is validated, fresh and passes the schema.
	certCache *CertCache

	// certListCache stores validated CertLists.
	certListCache *CertListCache

	// UseDataNameFwHint enables using the data name as the forwarding hint.
	// This flag is useful depending on application naming structure.
	//
	// When a Data is being verified, every certificate in the chain
	// will be fetched by attaching the original Data name as the
	// forwarding hint to the Interest.
	UseDataNameFwHint bool
}

// NewTrustConfig creates a new TrustConfig.
// ALl roots must be full names and already present in the keychain.
func NewTrustConfig(keyChain ndn.KeyChain, schema ndn.TrustSchema, roots []enc.Name) (*TrustConfig, error) {
	// Check arguments
	if keyChain == nil || schema == nil {
		return nil, fmt.Errorf("keychain and schema must not be nil")
	}

	// Check if we have some roots
	if len(roots) == 0 {
		return nil, fmt.Errorf("no trust anchors provided")
	}

	// The cache must start with all trust anchors
	certCache := NewCertCache()
	certListCache := NewCertListCache()

	// Check if all roots are present in the keychain
	for _, root := range roots {
		if certBytes, _ := keyChain.Store().Get(root, false); len(certBytes) == 0 {
			return nil, fmt.Errorf("trust anchor not found in keychain: %s", root)
		} else {
			certData, _, err := spec.Spec{}.ReadData(enc.NewBufferView(certBytes))
			if err != nil {
				return nil, fmt.Errorf("failed to parse trust anchor %s: %w", root, err)
			}
			certCache.Put(certData)
		}
	}

	return &TrustConfig{
		mutex:         sync.RWMutex{},
		keychain:      keyChain,
		schema:        schema,
		roots:         roots,
		certCache:     certCache,
		certListCache: certListCache,
	}, nil
}

func (tc *TrustConfig) String() string {
	return "trust-config"
}

// Suggest suggests a signer for a given name.
func (tc *TrustConfig) Suggest(name enc.Name) ndn.Signer {
	tc.mutex.RLock()

	keychain := tc.keychain
	store := keychain.Store()
	if tc.revocations != nil {
		keychain = &revocationKeyChain{
			KeyChain: keychain,
			store:    &revocationSigningStore{Store: keychain.Store(), revocations: tc.revocations},
		}
	}
	suggested := tc.schema.Suggest(name, keychain)
	checkRevocations := tc.revocations != nil
	tc.mutex.RUnlock()
	if suggested == nil || !checkRevocations {
		return suggested
	}
	locator := suggested.KeyLocator()
	if len(locator) == 0 {
		return nil
	}
	wire, err := keychain.Store().Get(locator, !locator.At(-1).IsVersion())
	if err != nil || len(wire) == 0 {
		return nil
	}
	cert, covered, err := spec.Spec{}.ReadData(enc.NewBufferView(wire))
	if err != nil || CertIsExpired(cert) {
		return nil
	}
	// Sign only with a locally verifiable chain. Retained certificates may
	// outlive their issuer's authority, including after another instance
	// inserts a revocation. This check never fetches from the network.
	valid := false
	tc.Validate(TrustConfigValidateArgs{
		Data: cert, DataSigCov: covered,
		Fetch: func(name enc.Name, config *ndn.InterestConfig, callback ndn.ExpressCallbackFunc) {
			wire, err := store.Get(name, config.CanBePrefix && !name.At(-1).IsVersion())
			if err != nil || len(wire) == 0 {
				if err == nil {
					err = fmt.Errorf("signing chain certificate is not retained locally: %s", name)
				}
				callback(ndn.ExpressCallbackArgs{Result: ndn.InterestResultError, Error: err})
				return
			}
			data, covered, err := spec.Spec{}.ReadData(enc.NewBufferView(wire))
			if err == nil && !name.IsPrefix(data.Name()) {
				err = fmt.Errorf("signing chain storage name mismatch: %s", name)
			}
			callback(ndn.ExpressCallbackArgs{
				Result: ndn.InterestResultData, Data: data, SigCovered: covered,
				RawData: enc.Wire{wire}, IsLocal: true, Error: err,
			})
		},
		Callback: func(accepted bool, err error) { valid = accepted && err == nil },
	})
	if !valid {
		return nil
	}
	return signer.WithKeyLocator(suggested, cert.Name())
}

// SetRevocationStore configures local revocation enforcement. Configure it
// before starting clients. Without a store, revocation checking is disabled.
func (tc *TrustConfig) SetRevocationStore(store RevocationStore) {
	tc.mutex.Lock()
	defer tc.mutex.Unlock()
	tc.revocations = store
}

func (tc *TrustConfig) revocationStore() RevocationStore {
	tc.mutex.RLock()
	defer tc.mutex.RUnlock()
	return tc.revocations
}

// InsertRevoke persists a record that the caller has authenticated and authorized.
// It does not validate signatures or application-specific publisher authority.
func (tc *TrustConfig) InsertRevoke(wire enc.Wire) error {
	store := tc.revocationStore()
	if store == nil {
		return fmt.Errorf("revocation store is not configured")
	}
	_, err := store.Insert(wire)
	return err
}

// CheckRevoke returns the effective revocation for the exact certificate.
func (tc *TrustConfig) CheckRevoke(cert ndn.Data) (*revocationtlv.RevocationRecord, error) {
	if cert == nil {
		return nil, fmt.Errorf("certificate is nil")
	}
	store := tc.revocationStore()
	if store == nil {
		return nil, nil
	}
	return store.Check(cert)
}

// SetSchema atomically replaces the trust schema.
func (tc *TrustConfig) SetSchema(schema ndn.TrustSchema) {
	if schema == nil {
		return
	}
	tc.mutex.Lock()
	tc.schema = schema
	tc.mutex.Unlock()
}

// TrustConfigValidateArgs are the arguments for the TrustConfig Validate function.
type TrustConfigValidateArgs struct {
	// Data is the packet to validate.
	Data ndn.Data
	// DataSigCov is the signature covered data wire.
	DataSigCov enc.Wire

	// Fetch is the fetch function to use for fetching certificates.
	// The fetcher MUST check the store for the certificate before fetching.
	Fetch func(enc.Name, *ndn.InterestConfig, ndn.ExpressCallbackFunc)
	// UseDataNameFwHint overrides trust config option.
	UseDataNameFwHint optional.Optional[bool]
	// Callback is the callback to call when validation is done.
	Callback func(bool, error)
	// OverrideName is an override for the data name (advanced usage).
	OverrideName enc.Name
	// ignore ValidityPeriod in the validation chain
	IgnoreValidity optional.Optional[bool]
	// origDataName is the original data name being verified.
	origDataName enc.Name

	// cert is the certificate to use for validation.
	// The caller is responsible for checking the expiry of the cert.
	cert ndn.Data
	// certSigCov is the signature covered certificate wire.
	certSigCov enc.Wire
	// certRaw is the raw certificate bytes (if fetched).
	certRaw enc.Wire
	// certIsValid indicates if the certificate has been already validated.
	certIsValid bool

	// crossSchemaIsValid indicates if the cross schema validation has been already done.
	crossSchemaIsValid bool

	// depth is the maximum depth of the validation chain.
	depth int

	// UseSignatureTime checks each signature against its signer's validity at
	// the packet's signed timestamp. IgnoreValidity overrides this check.
	UseSignatureTime optional.Optional[bool]
}

// Validate validates a Data packet using a fetch API.
func (tc *TrustConfig) Validate(args TrustConfigValidateArgs) {
	if args.Data == nil {
		args.Callback(false, fmt.Errorf("data is nil"))
		return
	}

	if len(args.DataSigCov) == 0 {
		args.Callback(false, fmt.Errorf("data sig covered is nil"))
		return
	}

	if args.origDataName == nil {
		// Always use original name here, not the override name
		args.origDataName = args.Data.Name()
	}

	// Prevent infinite recursion for signer loops
	if args.depth == 0 {
		args.depth = 32
	} else if args.depth <= 1 {
		args.Callback(false, fmt.Errorf("max depth reached"))
		return
	} else {
		args.depth--
	}

	// Make sure the data is signed
	signature := args.Data.Signature()
	if signature == nil {
		args.Callback(false, fmt.Errorf("signature is nil"))
		return
	}

	// Bail if the data is a cert and is not fresh
	if t, ok := args.Data.ContentType().Get(); ok && t == ndn.ContentTypeKey {
		if !isRevocationRecordName(args.Data.Name()) &&
			!args.UseSignatureTime.GetOr(false) && CertIsExpired(args.Data) &&
			!args.IgnoreValidity.GetOr(false) {
			args.Callback(false, fmt.Errorf("certificate is expired: %s", args.Data.Name()))
			return
		}
		if tc.rejectIfRevokedCert(args.Data, args.Callback) {
			return
		}
	}

	// Get the key locator
	keyLocator := signature.KeyName()
	if len(keyLocator) == 0 {
		args.Callback(false, fmt.Errorf("key locator is nil"))
		return
	}

	// If a certificate is provided, go directly to validation
	if args.cert != nil {
		if tc.rejectIfRevokedCert(args.cert, args.Callback) {
			return
		}

		certName := args.cert.Name()
		dataName := args.Data.Name()
		if len(args.OverrideName) > 0 {
			dataName = args.OverrideName
		}

		// Disallow empty names
		if len(dataName) == 0 {
			args.Callback(false, fmt.Errorf("data name is empty"))
			return
		}

		if !args.IgnoreValidity.GetOr(false) {
			if args.UseSignatureTime.GetOr(false) && !ValidateSigTime(args.Data, args.cert) {
				args.Callback(false, fmt.Errorf("data not signed during validity period: %s", args.cert.Name()))
				return
			}
			if !args.UseSignatureTime.GetOr(false) && CertIsExpired(args.cert) {
				args.Callback(false, fmt.Errorf("signing certificate is expired: %s", args.cert.Name()))
				return
			}
		}

		// Check schema if the key is allowed
		if args.crossSchemaIsValid {
			// continue
		} else if tc.schema.Check(dataName, certName) {
			// continue
		} else if args.Data.CrossSchema() != nil {
			tc.validateCrossSchema(TrustConfigValidateArgs{
				Data:       args.Data,
				DataSigCov: args.DataSigCov,

				Fetch: args.Fetch,
				Callback: func(valid bool, err error) {
					if valid && err == nil {
						// Continue validation with cross schema
						args.crossSchemaIsValid = true
						tc.Validate(args)
					} else {
						args.Callback(valid, fmt.Errorf("cross schema: %w", err))
					}
				},
				OverrideName:   args.OverrideName,
				IgnoreValidity: args.IgnoreValidity,
				cert:           args.cert,
				depth:          args.depth,

				UseSignatureTime: args.UseSignatureTime,
			})
			return
		} else {
			args.Callback(false, fmt.Errorf("trust schema mismatch: %s signed by %s", dataName, certName))
			return
		}

		// Validate signature on data
		valid, err := signer.ValidateData(args.Data, args.DataSigCov, args.cert)
		if !valid {
			args.Callback(false, fmt.Errorf("signature is invalid"))
			return
		}
		if err != nil {
			args.Callback(false, fmt.Errorf("signature validate error: %w", err))
			return
		}

		// Check if the certificate was already validated.
		// Since all roots are in cache, this breaks the recursion.
		if args.certIsValid {
			args.Callback(true, nil)
			return
		}

		// This should never happen, but just in case
		if len(args.certSigCov) == 0 {
			args.Callback(false, fmt.Errorf("cert sig covered is nil: %s", certName))
			return
		}

		// Monkey patch the callback to store the cert in
		// keychain and cache if the validation passes.
		origCallback := args.Callback
		args.Callback = func(valid bool, err error) {
			if valid && err == nil {
				// Cache is thread safe
				tc.certCache.Put(args.cert)

				// Keychain is not thread safe for inserts
				if len(args.certRaw) > 0 {
					tc.mutex.Lock()
					err := tc.keychain.InsertCert(args.certRaw.Join())
					tc.mutex.Unlock()
					if err != nil { // broken keychain
						log.Error(tc, "Failed to insert certificate to keychain", "name", args.cert.Name(), "err", err)
					}
				}
			} else {
				log.Warn(tc, "Received invalid certificate", "name", args.cert.Name(), "err", err)
			}

			origCallback(valid, err) // continue bubbling up result
		}

		// Recursively validate the certificate
		tc.Validate(TrustConfigValidateArgs{
			Data:       args.cert,
			DataSigCov: args.certSigCov,

			Fetch:          args.Fetch,
			Callback:       args.Callback,
			OverrideName:   nil,
			IgnoreValidity: args.IgnoreValidity,
			origDataName:   args.origDataName,

			cert:        nil,
			certSigCov:  nil,
			certRaw:     nil,
			certIsValid: false,

			crossSchemaIsValid: false,

			UseSignatureTime: args.UseSignatureTime,

			depth: args.depth,
		})
		return
	}

	// Handle self-signed certificate (potential trust anchor).
	if keyLocator.IsPrefix(args.Data.Name()) {
		tc.handleSelfSignedCert(args, keyLocator)
		return
	}

	// Reset all cert fields, this is just for extra safety
	// The code below might seem to have a lot of redundancy - this is intentional.
	args.cert = nil
	args.certSigCov = nil
	args.certRaw = nil
	args.certIsValid = false
	args.crossSchemaIsValid = false

	// Check the validated memcache for the certificate
	if cachedCert, ok := tc.certCache.Get(keyLocator); ok {
		if tc.rejectIfRevokedCert(cachedCert, args.Callback) {
			return
		}

		if tc.revocationStore() == nil || tc.isExplicitAnchorCert(cachedCert.Name()) {
			args.cert = cachedCert
			args.certIsValid = true
			tc.Validate(args)
			return
		}

		// A cached descendant is not proof that its issuers remain authorized.
		// Read its exact signed wire and revalidate the chain against the shared
		// revocation store, including records inserted by another TrustConfig.
		wire, err := tc.keychain.Store().Get(cachedCert.Name(), false)
		if err != nil {
			args.Callback(false, fmt.Errorf("read cached certificate: %w", err))
			return
		}
		if len(wire) > 0 {
			cert, sigCov, err := spec.Spec{}.ReadData(enc.NewBufferView(wire))
			if err != nil || !cert.Name().Equal(cachedCert.Name()) {
				args.Callback(false, fmt.Errorf("invalid cached certificate wire: %s", cachedCert.Name()))
				return
			}
			args.cert = cert
			args.certSigCov = sigCov
			tc.Validate(args)
			return
		}
		// A previous best-effort certificate write may have failed. Recover the
		// same certificate, not a different version under its key prefix.
		keyLocator = cachedCert.Name()
	}

	// Attach forwarding hint if needed
	var fwHint []enc.Name = nil
	if args.UseDataNameFwHint.GetOr(tc.UseDataNameFwHint) {
		fwHint = []enc.Name{args.origDataName}
	}

	// Cert not found, attempt to fetch from network.
	fetchCfg := &ndn.InterestConfig{
		CanBePrefix:    true,
		MustBeFresh:    true,
		ForwardingHint: fwHint,
	}
	triedLocal := false
	var cb ndn.ExpressCallbackFunc
	cb = func(res ndn.ExpressCallbackArgs) {
		if res.Error == nil && res.Result != ndn.InterestResultData {
			res.Error = fmt.Errorf("failed to fetch certificate (%s) with result: %s", keyLocator, res.Result)
		}

		if res.Error != nil {
			args.Callback(false, res.Error)
			return // failed to fetch cert
		}

		// Bail if not a certificate
		if t, ok := res.Data.ContentType().Get(); !ok || t != ndn.ContentTypeKey {
			if res.IsLocal && !triedLocal {
				triedLocal = true
				if res.Data != nil {
					_ = tc.keychain.Store().Remove(res.Data.Name())
				}
				args.Fetch(keyLocator, fetchCfg, cb)
				return
			}
			args.Callback(false, fmt.Errorf("non-certificate in chain: %s", res.Data.Name()))
			return
		}

		// Bail if the fetched cert is not fresh and not using signature time flow
		if !args.UseSignatureTime.GetOr(false) && CertIsExpired(res.Data) && !args.IgnoreValidity.GetOr(false) {
			args.Callback(false, fmt.Errorf("certificate is expired: %s", res.Data.Name()))
			return
		}

		// Fetched cert is fresh
		log.Debug(tc, "Fetched certificate from network", "cert", res.Data.Name())

		if tc.rejectIfRevokedCert(res.Data, args.Callback) {
			return
		}

		// Call again with the fetched cert
		args.cert = res.Data
		args.certSigCov = res.SigCovered
		args.certRaw = utils.If(!res.IsLocal, res.RawData, nil) // prevent double insert
		args.certIsValid = false

		// Continue validation with fetched cert
		tc.Validate(args)
	}
	args.Fetch(keyLocator, fetchCfg, cb)
}

func (tc *TrustConfig) validateCrossSchema(args TrustConfigValidateArgs) {
	crossWire := args.Data.CrossSchema()
	if crossWire == nil {
		panic("cross schema is nil")
	}

	// Parse the cross schema data
	crossData, crossDataSigCov, err := spec.Spec{}.ReadData(enc.NewWireView(crossWire))
	if err != nil {
		args.Callback(false, fmt.Errorf("failed to parse cross schema wire: %w", err))
		return
	}

	// Check validity period of the cross schema
	if !args.IgnoreValidity.GetOr(false) {
		if args.UseSignatureTime.GetOr(false) {
			// Cross schema was valid at signature time
			if !ValidateSigTime(args.Data, crossData) {
				args.Callback(false, fmt.Errorf("cross schema signature time invalid: %s", crossData.Name()))
				return
			}
		} else {
			if CertIsExpired(crossData) {
				args.Callback(false, fmt.Errorf("cross schema is expired: %s", crossData.Name()))
				return
			}
		}
	}

	// Parse the cross schema content
	cross, err := trust_schema.ParseCrossSchemaContent(enc.NewWireView(crossData.Content()), false)
	if err != nil {
		args.Callback(false, fmt.Errorf("failed to parse cross schema: %w", err))
		return
	}

	// Check if cross schema authorizes the certificate
	certName := args.cert.Name()
	dataName := args.Data.Name()
	if len(args.OverrideName) > 0 {
		dataName = args.OverrideName
	}
	if !cross.Match(dataName, certName) {
		args.Callback(false, fmt.Errorf("cross schema mismatch: %s signed by %s", dataName, certName))
		return
	}

	// Validate the cross schema signer to sign the original data
	tc.Validate(TrustConfigValidateArgs{
		Data:       crossData,
		DataSigCov: crossDataSigCov,

		Fetch:          args.Fetch,
		Callback:       args.Callback,
		OverrideName:   dataName, // original data
		IgnoreValidity: args.IgnoreValidity,

		depth: args.depth,

		UseSignatureTime: args.UseSignatureTime,
	})
}

func (tc *TrustConfig) handleSelfSignedCert(args TrustConfigValidateArgs, keyLocator enc.Name) {
	if len(args.DataSigCov) == 0 {
		args.Callback(false, fmt.Errorf("cert sig covered is nil: %s", args.Data.Name()))
		return
	}

	if args.UseSignatureTime.GetOr(false) && !args.IgnoreValidity.GetOr(false) && !ValidateSigTime(args.Data, args.Data) {
		args.Callback(false, fmt.Errorf("self-signed certificate signature time is outside its validity period: %s", args.Data.Name()))
		return
	}

	valid, err := signer.ValidateData(args.Data, args.DataSigCov, args.Data)
	if !valid {
		args.Callback(false, fmt.Errorf("signature is invalid"))
		return
	}
	if err != nil {
		args.Callback(false, fmt.Errorf("signature validate error: %w", err))
		return
	}

	anchorKeyName, err := KeyNameFromLocator(keyLocator)
	if err != nil {
		args.Callback(false, fmt.Errorf("invalid anchor key locator: %w", err))
		return
	}

	// If already a trust anchor
	trusted, err := tc.isTrustedAnchorCert(anchorKeyName, args.Data)
	if err != nil {
		args.Callback(false, err)
		return
	}
	if trusted {
		args.Callback(true, nil)
		return
	}

	// Otherwise, continue validation through a CertList
	tc.exploreCertList(certListArgs{
		args:         args,
		anchorCert:   args.Data,
		anchorRaw:    args.certRaw,
		anchorKey:    anchorKeyName,
		visitedLists: map[string]struct{}{},
		visitedCerts: map[string]struct{}{},
	}, anchorKeyName.Append(enc.NewKeywordComponent("auth")))
}

// PromoteAnchor installs a validated trust anchor into caches and keychain.
func (tc *TrustConfig) PromoteAnchor(cert ndn.Data, raw enc.Wire) {
	tc.promoteAnchor(cert, raw, true)
}

func (tc *TrustConfig) promoteAnchor(cert ndn.Data, raw enc.Wire, explicit bool) {
	if cert == nil {
		return
	}
	tc.certCache.Put(cert)
	name := cert.Name()

	// Persist the trust anchor if not already present and raw is available.
	if len(raw) > 0 {
		tc.mutex.Lock()
		_ = tc.keychain.InsertCert(raw.Join())
		tc.mutex.Unlock()
	}

	tc.mutex.Lock()
	defer tc.mutex.Unlock()
	roots := &tc.learnedRoots
	if explicit {
		roots = &tc.roots
	}
	for _, root := range *roots {
		if root.Equal(name) {
			return
		}
	}
	*roots = append(*roots, name)
}

func (tc *TrustConfig) isExplicitAnchorCert(name enc.Name) bool {
	tc.mutex.RLock()
	defer tc.mutex.RUnlock()
	for _, root := range tc.roots {
		if stripImplicitDigest(root).Equal(name) {
			return true
		}
	}
	return false
}

func (tc *TrustConfig) rejectIfRevokedCert(cert ndn.Data, callback func(bool, error)) bool {
	if cert == nil || isRevocationRecordName(cert.Name()) {
		return false
	}
	record, err := tc.CheckRevoke(cert)
	if err != nil {
		callback(false, fmt.Errorf("check certificate revocation: %w", err))
		return true
	}
	if record == nil {
		return false
	}
	callback(false, fmt.Errorf("certificate is revoked: %s", cert.Name()))
	return true
}

func (tc *TrustConfig) isTrustedAnchorCert(keyLocator enc.Name, cert ndn.Data) (bool, error) {
	tc.mutex.RLock()
	roots := append([]enc.Name(nil), tc.roots...)
	if tc.revocations == nil {
		roots = append(roots, tc.learnedRoots...)
	}
	store := tc.keychain.Store()
	tc.mutex.RUnlock()
	keyName, err := KeyNameFromLocator(keyLocator)
	if err != nil {
		return false, err
	}
	for _, root := range roots {
		rootKey, err := GetKeyNameFromCertName(root)
		if err != nil || !keyName.Equal(rootKey) {
			continue
		}
		wire, err := store.Get(root, false)
		if err != nil {
			return false, fmt.Errorf("read trusted anchor %s: %w", root, err)
		}
		if len(wire) == 0 {
			return false, fmt.Errorf("trusted anchor evidence is missing: %s", root)
		}
		pinned, _, err := spec.Spec{}.ReadData(enc.NewBufferView(wire))
		if err != nil || !pinned.Name().Equal(stripImplicitDigest(root)) {
			return false, fmt.Errorf("invalid trusted anchor evidence: %s", root)
		}
		if bytes.Equal(pinned.Content().Join(), cert.Content().Join()) {
			return true, nil
		}
	}
	return false, nil
}

type certListArgs struct {
	args         TrustConfigValidateArgs
	anchorCert   ndn.Data
	anchorRaw    enc.Wire
	anchorKey    enc.Name
	visitedLists map[string]struct{}
	visitedCerts map[string]struct{}
	lastError    error
}

func (tc *TrustConfig) exploreCertList(args certListArgs, prefix enc.Name) {
	key := prefix.TlvStr()
	if _, ok := args.visitedLists[key]; ok {
		args.args.Callback(false, fmt.Errorf("certlist loop"))
		return
	}
	args.visitedLists[key] = struct{}{}

	if wire, ok := tc.certListCache.getWire(prefix); ok {
		cached, covered, err := spec.Spec{}.ReadData(enc.NewWireView(wire))
		if err != nil {
			args.args.Callback(false, fmt.Errorf("parse cached CertList: %w", err))
			return
		}
		tc.processCertList(args, cached, covered, wire, false)
		return
	}

	var fwHint []enc.Name
	if args.args.UseDataNameFwHint.GetOr(tc.UseDataNameFwHint) && len(args.args.origDataName) > 0 {
		fwHint = []enc.Name{args.args.origDataName}
	}

	args.args.Fetch(prefix, &ndn.InterestConfig{
		CanBePrefix:    true,
		MustBeFresh:    true,
		ForwardingHint: fwHint,
	}, func(res ndn.ExpressCallbackArgs) {
		if res.Error == nil && res.Result != ndn.InterestResultData {
			res.Error = fmt.Errorf("failed to fetch CertList (%s) with result: %s", prefix, res.Result)
		}

		if res.Error != nil {
			args.args.Callback(false, res.Error)
			return
		}

		tc.processCertList(args, res.Data, res.SigCovered, res.RawData, !res.IsLocal)
	})
}

func (tc *TrustConfig) processCertList(args certListArgs, listData ndn.Data, listSigCov enc.Wire, raw enc.Wire, persist bool) {
	if listData == nil {
		args.args.Callback(false, fmt.Errorf("certlist missing"))
		return
	}
	if !CertListNameMatches(args.anchorKey, listData.Name()) {
		args.args.Callback(false, fmt.Errorf("certlist invalid"))
		return
	}
	if args.args.UseSignatureTime.GetOr(false) && !args.args.IgnoreValidity.GetOr(false) && !ValidateSigTime(listData, args.anchorCert) {
		args.args.Callback(false, fmt.Errorf("CertList signature time is outside anchor validity: %s", listData.Name()))
		return
	}
	if len(listSigCov) == 0 {
		args.args.Callback(false, fmt.Errorf("CertList signature-covered wire is missing"))
		return
	}
	valid, err := signer.ValidateData(listData, listSigCov, args.anchorCert)
	if !valid || err != nil {
		args.args.Callback(false, fmt.Errorf("certlist invalid: signature verification failed for anchor %s", args.anchorCert.Name()))
		return
	}
	tc.certListCache.putWire(args.anchorKey, listData, raw)

	names, err := DecodeCertList(listData.Content())
	if err != nil {
		args.args.Callback(false, fmt.Errorf("certlist invalid: %w", err))
		return
	}
	if persist && len(raw) > 0 {
		if err := tc.keychain.Store().Put(listData.Name(), raw.Join()); err != nil {
			log.Warn(tc, "Failed to store CertList", "name", listData.Name(), "err", err)
		}
	}
	tc.tryListedCerts(args, names, 0)
}

func (tc *TrustConfig) tryListedCerts(args certListArgs, names []enc.Name, idx int) {
	if idx >= len(names) {
		err := fmt.Errorf("no chain to trusted anchor %s (tried %d certs from CertList)", args.anchorKey, len(names))
		if args.lastError != nil {
			err = fmt.Errorf("%w: %w", err, args.lastError)
		}
		args.args.Callback(false, err)
		return
	}

	name := names[idx]
	if !args.anchorKey.IsPrefix(name) {
		log.Debug(tc, "redirected cert name mismatch", "anchor", args.anchorKey, "redirect", name)
		args.lastError = fmt.Errorf("CertList certificate name is outside anchor key: %s", name)
		tc.tryListedCerts(args, names, idx+1)
		return
	}
	if _, ok := args.visitedCerts[name.TlvStr()]; ok {
		tc.tryListedCerts(args, names, idx+1)
		return
	}
	args.visitedCerts[name.TlvStr()] = struct{}{}

	if tc.revocationStore() == nil {
		if _, ok := tc.certCache.Get(name); ok {
			tc.promoteAnchor(args.anchorCert, args.anchorRaw, false)
			args.args.Callback(true, nil)
			return
		}
	}

	var fwHint []enc.Name
	if args.args.UseDataNameFwHint.GetOr(tc.UseDataNameFwHint) && len(args.args.origDataName) > 0 {
		fwHint = []enc.Name{args.args.origDataName}
	}

	args.args.Fetch(name, &ndn.InterestConfig{
		CanBePrefix:    true,
		MustBeFresh:    true,
		ForwardingHint: fwHint,
	}, func(res ndn.ExpressCallbackArgs) {
		if res.Error == nil && res.Result != ndn.InterestResultData {
			res.Error = fmt.Errorf("failed to fetch certificate (%s) with result: %s", name, res.Result)
		}

		if res.Error != nil {
			args.lastError = res.Error
			tc.tryListedCerts(args, names, idx+1)
			return
		}

		if t, ok := res.Data.ContentType().Get(); !ok || t != ndn.ContentTypeKey {
			tc.tryListedCerts(args, names, idx+1)
			return
		}

		tc.Validate(TrustConfigValidateArgs{
			Data:       res.Data,
			DataSigCov: res.SigCovered,

			Fetch:             args.args.Fetch,
			UseDataNameFwHint: args.args.UseDataNameFwHint,
			Callback: func(valid bool, err error) {
				if valid && err == nil {
					tc.certCache.Put(res.Data)
					if len(res.RawData) > 0 {
						tc.mutex.Lock()
						_ = tc.keychain.InsertCert(res.RawData.Join())
						tc.mutex.Unlock()
					}
					tc.promoteAnchor(args.anchorCert, args.anchorRaw, false)
					args.args.Callback(true, nil)
					return
				}
				args.lastError = err
				tc.tryListedCerts(args, names, idx+1)
			},
			IgnoreValidity: args.args.IgnoreValidity,
			origDataName:   args.args.origDataName,
			depth:          args.args.depth,

			UseSignatureTime: args.args.UseSignatureTime,
		})
	})
}

// ValidateSigTime reports whether the packet's signature time falls within
// the signing certificate's inclusive validity period.
func ValidateSigTime(data ndn.Data, cert ndn.Data) bool {
	if data == nil || data.Signature() == nil || cert == nil || cert.Signature() == nil {
		return false
	}

	sigTime := data.Signature().SigTime()

	if sigTime == nil {
		return false
	}

	notBefore, notAfter := cert.Signature().Validity()
	if val, ok := notBefore.Get(); !ok || sigTime.Before(val) {
		return false
	}
	if val, ok := notAfter.Get(); !ok || sigTime.After(val) {
		return false
	}

	return true
}
