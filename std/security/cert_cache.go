package security

import (
	"bytes"
	"sync"
	"time"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/ndn"
)

// CertCache is a memcache for certificates.
// It stores certificates by their name and key locator.
// Only the most recent certificate is stored.
// The cache is thread-safe.
type CertCache struct {
	cache sync.Map
}

type certCacheEntry struct {
	data   ndn.Data
	expiry time.Time
}

// CertListCache stores validated CertList Data packets keyed by prefix and full name.
type CertListCache struct {
	cache sync.Map
}

type certListCacheEntry struct {
	data ndn.Data
	wire enc.Wire
}

// NewCertListCache creates a new CertListCache.
func NewCertListCache() *CertListCache {
	return &CertListCache{}
}

// Get returns a cached CertList for the given prefix or full name.
func (clc *CertListCache) Get(prefix enc.Name) (ndn.Data, bool) {
	if v, ok := clc.cache.Load(prefix.TlvStr()); ok {
		if entry, ok := v.(certListCacheEntry); ok {
			return entry.data, true
		}
	}
	return nil, false
}

// Put stores a parsed CertList, preferring newer versions. TrustConfig needs
// its original signed wire before using a cached list for authorization.
func (clc *CertListCache) Put(anchorKeyName enc.Name, data ndn.Data) {
	clc.putWire(anchorKeyName, data, nil)
}

func (clc *CertListCache) getWire(prefix enc.Name) (enc.Wire, bool) {
	if v, ok := clc.cache.Load(prefix.TlvStr()); ok {
		if entry, ok := v.(certListCacheEntry); ok && len(entry.wire) > 0 {
			return enc.Wire{bytes.Clone(entry.wire.Join())}, true
		}
	}
	return nil, false
}

func (clc *CertListCache) putWire(anchorKeyName enc.Name, data ndn.Data, wire enc.Wire) {
	prefix, err := CertListPrefix(anchorKeyName)
	if err != nil {
		return
	}
	key := prefix.TlvStr()
	if v, ok := clc.cache.Load(key); ok {
		if old, ok := v.(certListCacheEntry); ok && !isCertListNewer(old.data, data) {
			if !old.data.Name().Equal(data.Name()) || len(old.wire) > 0 || len(wire) == 0 {
				return
			}
		}
	}
	entry := certListCacheEntry{data: data}
	if len(wire) > 0 {
		entry.wire = enc.Wire{bytes.Clone(wire.Join())}
	}
	clc.cache.Store(key, entry)
	clc.cache.Store(data.Name().TlvStr(), entry)
}

func isCertListNewer(old, new ndn.Data) bool {
	return CertListVersion(new.Name()) > CertListVersion(old.Name())
}

// (AI GENERATED DESCRIPTION): Creates and returns a new, empty CertCache instance.
func NewCertCache() *CertCache {
	return &CertCache{}
}

// Get retrieves a certificate from the cache.
// The name can be either the certificate name or the key locator.
// If the cert expires in less than 5 minutes, it is considered stale.
func (cc *CertCache) Get(name enc.Name) (ndn.Data, bool) {
	str := name.TlvStr()
	if v, ok := cc.cache.Load(str); ok {
		entry := v.(certCacheEntry)
		if entry.expiry.After(time.Now().Add(5 * time.Minute)) {
			return entry.data, true
		} else {
			cc.cache.Delete(str)
		}
	}
	return nil, false
}

// Put stores a certificate in the cache
func (cc *CertCache) Put(cert ndn.Data) {
	_, expiry := cert.Signature().Validity()
	if !expiry.IsSet() {
		return // huh?
	}

	entry := certCacheEntry{
		data:   cert,
		expiry: expiry.Unwrap(),
	}

	// Store the certificate by its own name
	cc.cache.Store(cert.Name().TlvStr(), entry)

	// Store the certificate by the key locator w/ issuer
	cc.cache.Store(cert.Name().Prefix(-1).TlvStr(), entry)

	// Store the certificate by the key locator w/o issuer
	cc.cache.Store(cert.Name().Prefix(-2).TlvStr(), entry)
}
