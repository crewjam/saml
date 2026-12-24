package samlidp

import (
	"errors"
	"fmt"
	"slices"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/xmlenc"
)

// EnableInsecureAESCBC lets the IdP encrypt to an SP with AES-CBC when the
// SP's metadata lists AES-CBC block ciphers and no AES-GCM one. Pass it to
// New.
//
// By default the IdP encrypts assertions, and the NameIDs of
// LogoutRequests, only with AES-GCM: with the strongest AES-GCM cipher the
// SP's metadata lists for its encryption key, or AES-256-GCM if it lists
// no block cipher, and it refuses to encrypt to an SP that lists only
// AES-CBC. AES-CBC has no integrity protection: an SP that decrypts before
// it checks a signature over what it decrypted can be made to reveal the
// plaintext, by an attacker who sends it modified ciphertexts and watches
// whether they decrypt.
//
// Even with this option, an SP that lists no block cipher gets AES-GCM. An
// SP that cannot decrypt AES-GCM, and does not say so, needs its metadata
// to list the AES-CBC ciphers it supports, such as
// http://www.w3.org/2001/04/xmlenc#aes128-cbc, in the EncryptionMethods of
// its encryption key. Keep the Response signed for such SPs (see
// saml.SignResponseAndAssertion), so that one that checks the signature
// first is not exposed.
//
// It also lets a saml.IdentityProvider's AssertionEncrypter or
// LogoutNameIDEncrypter, set with an IdentityProviderOption, use AES-CBC.
var EnableInsecureAESCBC Option = optionFunc(func(c *Config, _ *configOptions) { c.allowCBC = true })

// EnableInsecureRSAOAEPSHA1 lets the IdP encrypt to an SP with RSA-OAEP
// key transport that uses SHA-1, when the SP's metadata lists
// http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p, whose mask generation
// function is always MGF1 with SHA-1, and not
// http://www.w3.org/2009/xmlenc11#rsa-oaep. Pass it to New.
//
// By default the IdP encrypts the key of each encrypted assertion or NameID
// with XML Encryption 1.1 RSA-OAEP using a SHA-2 digest for both the digest
// and MGF1, and refuses to encrypt to an SP whose metadata lists only key
// transport algorithms that need SHA-1. If the SP's metadata lists
// http://www.w3.org/2009/xmlenc11#rsa-oaep, the digest is the strongest of
// SHA-512, SHA-384 and SHA-256 that it names for it, in the ds:DigestMethod
// of an EncryptionMethod, or SHA-512 if it names none, among those that
// WithAlgorithmPolicy allows. An SP whose
// metadata lists no key transport algorithm gets RSA-OAEP with SHA-256,
// even with this option: one that cannot decrypt it needs its metadata to
// list rsa-oaep-mgf1p. RSA PKCS#1 v1.5 key transport is never used.
//
// No attack is known on RSA-OAEP with SHA-1, whose security does not rest
// on collision resistance, the property of SHA-1 that is broken. It is off
// by default because SHA-1 is being retired everywhere (NIST is to
// disallow it after 2030), and because the SPs that cannot use SHA-256 are
// the ones least likely to support anything else this package wants.
//
// It also lets a saml.IdentityProvider's AssertionEncrypter or
// LogoutNameIDEncrypter, set with an IdentityProviderOption, use SHA-1.
var EnableInsecureRSAOAEPSHA1 Option = optionFunc(func(c *Config, _ *configOptions) { c.allowSHA1 = true })

const (
	algorithmRSAOAEPMGF1P = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"
	algorithmRSAOAEP11    = "http://www.w3.org/2009/xmlenc11#rsa-oaep"
	algorithmRSA15        = "http://www.w3.org/2001/04/xmlenc#rsa-1_5"
)

// The block ciphers the IdP chooses from, from the strongest to the weakest.
var (
	gcmBlockCiphers = []xmlenc.BlockCipher{xmlenc.AES256GCM, xmlenc.AES192GCM, xmlenc.AES128GCM}
	cbcBlockCiphers = []xmlenc.BlockCipher{xmlenc.AES256CBC, xmlenc.AES192CBC, xmlenc.AES128CBC}
)

// encryptionPolicy chooses and checks the algorithms the IdP encrypts
// with.
type encryptionPolicy struct {
	allowCBC, allowSHA1 bool
}

func (c *Config) encryption() encryptionPolicy {
	return encryptionPolicy{allowCBC: c.allowCBC, allowSHA1: c.allowSHA1}
}

// apply makes idp encrypt assertions and logout NameIDs only as p allows.
// An AssertionEncrypter or LogoutNameIDEncrypter set on idp is moved into
// the matching Func, which checks it each time it is used; so is what a
// Func set on idp returns.
func (p encryptionPolicy) apply(idp *saml.IdentityProvider) {
	idp.AssertionEncrypterFunc = p.encrypterFunc(idp.AssertionEncrypter, idp.AssertionEncrypterFunc, idp.AlgorithmPolicy)
	idp.AssertionEncrypter = nil
	idp.LogoutNameIDEncrypterFunc = p.encrypterFunc(idp.LogoutNameIDEncrypter, idp.LogoutNameIDEncrypterFunc, idp.AlgorithmPolicy)
	idp.LogoutNameIDEncrypter = nil
}

func (p encryptionPolicy) encrypterFunc(configured xmlenc.Encrypter, fn func([]saml.EncryptionMethod) (xmlenc.Encrypter, error), algorithms *saml.AlgorithmPolicy) func([]saml.EncryptionMethod) (xmlenc.Encrypter, error) {
	return func(methods []saml.EncryptionMethod) (xmlenc.Encrypter, error) {
		switch {
		case configured != nil:
			return configured, p.check(configured)
		case fn != nil:
			enc, err := fn(methods)
			if err != nil {
				return nil, err
			}
			if enc == nil {
				return nil, errors.New("samlidp: the encrypter function returned no encrypter")
			}
			return enc, p.check(enc)
		default:
			return p.choose(methods, algorithms)
		}
	}
}

// choose returns the Encrypter for an SP whose metadata lists methods for
// its encryption key, or an error if p allows none of the algorithms it
// lists.
//
// The key transport is the strongest that algorithms allows and that
// methods lists (see saml.EncryptionMethod.ListsKeyTransport): XML
// Encryption 1.1 RSA-OAEP with SHA-512, SHA-384 and SHA-256 and then, if p
// allows SHA-1, RSA-OAEP-MGF1P with the same digests and with SHA-1. If
// methods lists no key transport, it is RSA-OAEP with SHA-256, or with the
// strongest digest that algorithms allows if it does not allow that. The block
// cipher is chosen in the same way, from gcmBlockCiphers and then, if p
// allows AES-CBC, cbcBlockCiphers.
//
// If methods lists algorithms that p allows, but none that algorithms
// allows too, choose returns one of them, and package saml refuses to
// encrypt with it.
func (p encryptionPolicy) choose(methods []saml.EncryptionMethod, algorithms *saml.AlgorithmPolicy) (xmlenc.Encrypter, error) {
	listed := make(map[string]bool, len(methods))
	for _, m := range methods {
		listed[m.Algorithm] = true
	}
	lists := func(e xmlenc.RSA) bool {
		for _, m := range methods {
			if m.ListsKeyTransport(e.Algorithm(), e.DigestMethod.Algorithm()) {
				return true
			}
		}
		return false
	}
	allows := func(e xmlenc.RSA) bool {
		return algorithms.CheckKeyTransport(e.Algorithm(), e.DigestMethod.Algorithm()) == nil
	}

	keyTransports := []xmlenc.RSA{xmlenc.OAEP_SHA512(), xmlenc.OAEP_SHA384(), xmlenc.OAEP_SHA256()}
	if p.allowSHA1 {
		for _, digest := range []xmlenc.DigestMethod{xmlenc.SHA512, xmlenc.SHA384, xmlenc.SHA256, xmlenc.SHA1} {
			e := xmlenc.OAEP()
			e.DigestMethod = digest
			keyTransports = append(keyTransports, e)
		}
	}
	if !listed[algorithmRSAOAEP11] && !listed[algorithmRSAOAEPMGF1P] && !listed[algorithmRSA15] {
		// No key transport is listed, so the SP gets RSA-OAEP with SHA-256,
		// as always and whatever p allows, or with the strongest digest
		// that algorithms allows if it does not allow SHA-256.
		keyTransports = []xmlenc.RSA{xmlenc.OAEP_SHA256(), xmlenc.OAEP_SHA512(), xmlenc.OAEP_SHA384()}
		lists = func(xmlenc.RSA) bool { return true }
	}
	enc, ok := first(keyTransports, lists, allows)
	switch {
	case ok:
	case listed[algorithmRSAOAEP11]:
		return nil, errors.New("samlidp: the service provider's metadata lists RSA-OAEP key transport (" + algorithmRSAOAEP11 + ") only with a digest or mask generation function that is not supported")
	case listed[algorithmRSAOAEPMGF1P] && !p.allowSHA1:
		return nil, errors.New("samlidp: the service provider's metadata lists RSA-OAEP key transport only with SHA-1 (" + algorithmRSAOAEPMGF1P + "), not " + algorithmRSAOAEP11 + "; see EnableInsecureRSAOAEPSHA1")
	case listed[algorithmRSAOAEPMGF1P]:
		return nil, errors.New("samlidp: the service provider's metadata lists RSA-OAEP key transport (" + algorithmRSAOAEPMGF1P + ") only with a digest that is not supported")
	default:
		return nil, errors.New("samlidp: the service provider's metadata lists only RSA PKCS#1 v1.5 key transport, which is insecure and never used")
	}

	listsCipher := func(bc xmlenc.BlockCipher) bool { return listed[bc.Algorithm()] }
	allowsCipher := func(bc xmlenc.BlockCipher) bool { return algorithms.CheckBlockCipher(bc.Algorithm()) == nil }
	blockCiphers := gcmBlockCiphers
	if p.allowCBC {
		blockCiphers = append(slices.Clone(gcmBlockCiphers), cbcBlockCiphers...)
	}
	if enc.BlockCipher, ok = first(blockCiphers, listsCipher, allowsCipher); ok {
		return enc, nil
	}
	if _, ok := first(cbcBlockCiphers, listsCipher, allowsCipher); ok {
		return nil, errors.New("samlidp: the service provider's metadata lists only AES-CBC block ciphers, which have no integrity protection; see EnableInsecureAESCBC")
	}
	// No block cipher is listed.
	enc.BlockCipher, _ = first(gcmBlockCiphers, func(xmlenc.BlockCipher) bool { return true }, allowsCipher)
	return enc, nil
}

// first returns the first of ranked that the SP lists and the algorithm
// policy allows or, if it allows none of those, the first that the SP
// lists, which package saml then refuses. ok is false if the SP lists none.
func first[T any](ranked []T, lists, allows func(T) bool) (rv T, ok bool) {
	for _, candidate := range ranked {
		if lists(candidate) && allows(candidate) {
			return candidate, true
		}
	}
	for _, candidate := range ranked {
		if lists(candidate) {
			return candidate, true
		}
	}
	return rv, false
}

// check returns an error if enc uses an algorithm p does not allow. It can
// only check an xmlenc.RSA: an Encrypter of another type is used as it is.
func (p encryptionPolicy) check(enc xmlenc.Encrypter) error {
	var rsa xmlenc.RSA
	switch e := enc.(type) {
	case xmlenc.RSA:
		rsa = e
	case *xmlenc.RSA:
		if e == nil {
			return errors.New("samlidp: the encrypter is a nil *xmlenc.RSA")
		}
		rsa = *e
	default:
		return nil
	}
	switch rsa.Algorithm() {
	case algorithmRSA15:
		return errors.New("samlidp: the encrypter uses RSA PKCS#1 v1.5 key transport, which is insecure and never used")
	case algorithmRSAOAEPMGF1P:
		if !p.allowSHA1 {
			return errors.New("samlidp: the encrypter uses " + algorithmRSAOAEPMGF1P + ", whose MGF1 uses SHA-1; see EnableInsecureRSAOAEPSHA1")
		}
	case algorithmRSAOAEP11:
		if rsa.DigestMethod != nil && rsa.DigestMethod.Algorithm() == xmlenc.SHA1.Algorithm() && !p.allowSHA1 {
			return errors.New("samlidp: the encrypter uses RSA-OAEP with SHA-1; see EnableInsecureRSAOAEPSHA1")
		}
	}
	if rsa.BlockCipher != nil && !p.allowCBC {
		for _, bc := range cbcBlockCiphers {
			if rsa.BlockCipher.Algorithm() == bc.Algorithm() {
				return fmt.Errorf("samlidp: the encrypter uses %s, which has no integrity protection; see EnableInsecureAESCBC", bc.Algorithm())
			}
		}
	}
	return nil
}

// checkConfigured returns an error if an encrypter set on idp, before
// apply, uses an algorithm p does not allow.
func (p encryptionPolicy) checkConfigured(idp *saml.IdentityProvider) error {
	for _, enc := range []xmlenc.Encrypter{idp.AssertionEncrypter, idp.LogoutNameIDEncrypter} {
		if enc != nil {
			if err := p.check(enc); err != nil {
				return err
			}
		}
	}
	return nil
}
