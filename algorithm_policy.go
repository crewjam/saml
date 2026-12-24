package saml

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/crewjam/saml/internal/rsaoaep"
	"github.com/crewjam/saml/internal/signerutil"
	"github.com/crewjam/saml/internal/xmldsig"
	"github.com/crewjam/saml/xmlenc"
)

const (
	algorithmRSAOAEPMGF1P = rsaoaep.MGF1P
	algorithmRSAOAEP11    = rsaoaep.OAEP11
	algorithmRSA15        = rsaoaep.RSA15
)

// AlgorithmPolicy limits the algorithms and key sizes that a
// ServiceProvider or IdentityProvider uses. It applies to the messages it
// accepts and to those it makes, with every binding, and to the metadata
// it signs.
//
// The zero value of a field sets no limit, and neither does a nil
// *AlgorithmPolicy. A non-nil empty list allows nothing. Do not change a
// policy once it is in use.
//
// Apart from the AllowExperimental fields, a policy only restricts: it does
// not enable algorithms this package does not support, nor turn off
// RejectSHA1Signatures. What it refuses fails with
// an error that matches ErrUnsupported.
type AlgorithmPolicy struct {
	// MinRSAKeySize is the smallest RSA key, in bits, to verify or make a
	// signature with, or to encrypt to or decrypt with. XML Signature 1.1
	// §6.4.2 requires 2048 of keys that sign, and recommends 3072 for
	// signatures that will be verified after 2030.
	MinRSAKeySize int

	// Curves lists the elliptic curves to verify or make ECDSA signatures
	// with.
	Curves []elliptic.Curve

	// SignatureMethods lists the identifiers of the signature algorithms to
	// accept and make, such as dsig.RSASHA256SignatureMethod. They are the
	// SignatureMethod of an XML signature and the SigAlg of the
	// HTTP-Redirect and HTTP-POST-SimpleSign bindings.
	SignatureMethods []string

	// DigestMethods lists the identifiers of the digest algorithms that XML
	// signatures may use for what they sign, such as
	// xmlenc.SHA256.Algorithm().
	DigestMethods []string

	// BlockCiphers lists the identifiers of the algorithms that data may be
	// encrypted with, such as xmlenc.AES256GCM.Algorithm().
	BlockCiphers []string

	// KeyTransports lists the identifiers of the algorithms that the key of
	// encrypted data may be encrypted with, such as
	// http://www.w3.org/2009/xmlenc11#rsa-oaep. When data is encrypted to
	// several recipients, it applies to the key of each.
	KeyTransports []string

	// KeyTransportDigests lists the identifiers of the digest algorithms
	// that RSA-OAEP key transport may use, both as its digest and in its
	// mask generation function. The mask generation function of
	// http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p is always SHA-1.
	KeyTransportDigests []string

	// AllowExperimentalMLDSA lets signatures with ML-DSA (FIPS 204), a
	// post-quantum algorithm, be made and verified, with the methods
	// MLDSA44SignatureMethod, MLDSA65SignatureMethod and
	// MLDSA87SignatureMethod. SignatureMethods, if not nil, must list them
	// too. It needs a program built with Go 1.27 or later.
	//
	// It is experimental: the methods come from an Internet-Draft,
	// draft-eastlake-rfc9231bis-xmlsec-uris-12, which may still change or be
	// abandoned. If it changes, so will this package, without support for
	// the earlier form. Use it only where you control both sides.
	//
	// The signatures and certificates are large, 6 and 10 KB for ML-DSA-87
	// in base64: prefer the HTTP-POST binding to HTTP-Redirect, as many
	// servers refuse URLs over 8 KB. An IdentityProvider with an ML-DSA key
	// needs LogoutStateKey for logouts that go through the browser.
	AllowExperimentalMLDSA bool

	// AllowExperimentalMLKEM enables encryption with ML-KEM (FIPS 203), a
	// post-quantum algorithm. Assertions and NameIDs are then encrypted to
	// the ML-KEM key that a peer's metadata publishes, if any, in preference
	// to its certificate and to a configured Encrypter. What a peer
	// encrypts, attributes included, is decrypted with the
	// ExperimentalMLKEMKeys of the ServiceProvider or IdentityProvider.
	// KeyTransports, KeyTransportDigests and BlockCiphers, if not nil, must
	// list xmlenc.MLKEM768Algorithm or xmlenc.MLKEM1024Algorithm, SHA-384
	// and AES-256-GCM.
	//
	// It is experimental, and probably interoperates only with this version
	// of this package: the Internet-Draft it is based on is incomplete, and
	// the format will change without support for this one. See xmlenc.MLKEM.
	// Use it only where you control both sides, and upgrade them together.
	//
	// The ciphertexts are large: an IdentityProvider that sets
	// EncryptLogoutNameID must set LogoutStateKey too. Without it, the
	// cookie of a logout through the browser has no room for a NameID
	// encrypted with ML-KEM-1024, and the service provider is not logged out.
	AllowExperimentalMLKEM bool
}

// The experimental signature methods for ML-DSA keys. See
// AlgorithmPolicy.AllowExperimentalMLDSA.
const (
	MLDSA44SignatureMethod = xmldsig.MLDSA44SignatureMethod
	MLDSA65SignatureMethod = xmldsig.MLDSA65SignatureMethod
	MLDSA87SignatureMethod = xmldsig.MLDSA87SignatureMethod
)

// checkExperimental returns an error if signatureMethod is experimental and
// p does not allow it.
func (p *AlgorithmPolicy) checkExperimental(signatureMethod string) error {
	if xmldsig.IsMLDSAMethod(signatureMethod) && (p == nil || !p.AllowExperimentalMLDSA) {
		return classify(fmt.Errorf("signature method %q is experimental and not enabled (see AlgorithmPolicy.AllowExperimentalMLDSA)", signatureMethod), ErrUnsupported)
	}
	return nil
}

// CNSA1AlgorithmPolicy returns a policy that allows only the algorithms of
// NSA's Commercial National Security Algorithm Suite 1.0: RSA keys of at
// least 3072 bits, the P-384 curve, SHA-384 or SHA-512, and AES-256 (here,
// only with GCM).
//
// CNSA 1.0 is what US national security systems use until they move to the
// post-quantum algorithms of CNSA 2.0, which this policy does not allow.
// The policy does not by itself make an application compliant: it does not
// cover TLS, or which implementation of the algorithms is used.
//
// Many identity providers sign with SHA-256, and are refused.
func CNSA1AlgorithmPolicy() *AlgorithmPolicy {
	digests := []string{xmlenc.SHA384.Algorithm(), xmlenc.SHA512.Algorithm()}
	return &AlgorithmPolicy{
		MinRSAKeySize: 3072,
		Curves:        []elliptic.Curve{elliptic.P384()},
		SignatureMethods: []string{
			dsig.RSASHA384SignatureMethod, dsig.RSASHA512SignatureMethod,
			dsig.ECDSASHA384SignatureMethod, dsig.ECDSASHA512SignatureMethod,
		},
		DigestMethods:       digests,
		BlockCiphers:        []string{xmlenc.AES256GCM.Algorithm()},
		KeyTransports:       []string{algorithmRSAOAEP11},
		KeyTransportDigests: slices.Clone(digests),
	}
}

// checkListed returns an error if allowed is not nil and does not contain
// algorithm.
func checkListed(kind string, allowed []string, algorithm string) error {
	if allowed == nil || slices.Contains(allowed, algorithm) {
		return nil
	}
	return classify(fmt.Errorf("%s %q is not allowed by the algorithm policy", kind, algorithm), ErrUnsupported)
}

// CheckPublicKey returns an error if p does not allow pub, because it is
// too small or uses another curve.
func (p *AlgorithmPolicy) CheckPublicKey(pub crypto.PublicKey) error {
	if p == nil {
		return nil
	}
	switch pub := pub.(type) {
	case *rsa.PublicKey:
		if size := pub.N.BitLen(); size < p.MinRSAKeySize {
			return classify(fmt.Errorf("the RSA key has %d bits, and the algorithm policy requires at least %d", size, p.MinRSAKeySize), ErrUnsupported)
		}
	case *ecdsa.PublicKey:
		if p.Curves != nil && !slices.Contains(p.Curves, pub.Curve) {
			return classify(fmt.Errorf("the ECDSA key uses curve %s, which is not allowed by the algorithm policy", pub.Params().Name), ErrUnsupported)
		}
	}
	return nil
}

// signatureMethodDigests has, for each signature method this package makes
// signatures with, the digest algorithm it uses for what it signs.
var signatureMethodDigests = map[string]string{
	dsig.RSASHA1SignatureMethod:     xmlenc.SHA1.Algorithm(),
	dsig.RSASHA256SignatureMethod:   xmlenc.SHA256.Algorithm(),
	dsig.RSASHA384SignatureMethod:   xmlenc.SHA384.Algorithm(),
	dsig.RSASHA512SignatureMethod:   xmlenc.SHA512.Algorithm(),
	dsig.ECDSASHA1SignatureMethod:   xmlenc.SHA1.Algorithm(),
	dsig.ECDSASHA256SignatureMethod: xmlenc.SHA256.Algorithm(),
	dsig.ECDSASHA384SignatureMethod: xmlenc.SHA384.Algorithm(),
	dsig.ECDSASHA512SignatureMethod: xmlenc.SHA512.Algorithm(),
	MLDSA44SignatureMethod:          xmlenc.SHA256.Algorithm(),
	MLDSA65SignatureMethod:          xmlenc.SHA384.Algorithm(),
	MLDSA87SignatureMethod:          xmlenc.SHA512.Algorithm(),
}

// CheckSigner returns an error if p does not allow making signatures with
// the key whose public key is pub and signatureMethod.
func (p *AlgorithmPolicy) CheckSigner(pub crypto.PublicKey, signatureMethod string) error {
	if err := p.checkExperimental(signatureMethod); err != nil {
		return err
	}
	if p == nil {
		return nil
	}
	if err := p.CheckPublicKey(pub); err != nil {
		return err
	}
	if err := checkListed("signature method", p.SignatureMethods, signatureMethod); err != nil {
		return err
	}
	return checkListed("digest method", p.DigestMethods, signatureMethodDigests[signatureMethod])
}

// DefaultSignatureMethod returns the signature method to use with the key
// whose public key is pub when none is configured. supported is the
// Extensions of the metadata of the peer that will verify the signature:
// that of its role, then that of its entity. Nil ones are ignored.
//
// It is the first signature method that the peer lists, in the first of
// supported that lists any algorithm (Metadata Profile for Algorithm
// Support §2.5), among those p allows. SHA-1 is not chosen. If there is
// none, it is the method this package prefers for the key: SHA-256 for RSA
// and P-256, SHA-384 for P-384 and SHA-512 for P-521; or, if p does not
// allow that, the first with a longer digest that it allows. If p allows
// none, it is the preferred one, which CheckSigner then refuses.
//
// An ML-DSA key has only one method.
func (p *AlgorithmPolicy) DefaultSignatureMethod(pub crypto.PublicKey, supported ...*Extensions) string {
	if method := xmldsig.MLDSAMethod(pub); method != "" {
		return method
	}
	preferred := defaultSignatureMethod(pub)
	methods := []string{dsig.RSASHA256SignatureMethod, dsig.RSASHA384SignatureMethod, dsig.RSASHA512SignatureMethod}
	if _, ok := pub.(*ecdsa.PublicKey); ok {
		methods = []string{dsig.ECDSASHA256SignatureMethod, dsig.ECDSASHA384SignatureMethod, dsig.ECDSASHA512SignatureMethod}
	}
	usable := func(method string) bool { return p.CheckSigner(pub, method) == nil }

	for _, ext := range supported {
		if ext == nil || len(ext.SigningMethods) == 0 && len(ext.DigestMethods) == 0 {
			continue
		}
		if len(ext.SigningMethods) == 0 {
			// Only digests are listed: any signature method will do.
			for _, digest := range ext.DigestMethods {
				for _, method := range methods {
					if signatureMethodDigests[method] == digest.Algorithm && usable(method) {
						return method
					}
				}
			}
			break
		}
		for _, m := range ext.SigningMethods {
			if slices.Contains(methods, m.Algorithm) && m.allowsKey(pub) && ext.listsDigestOf(m.Algorithm) && usable(m.Algorithm) {
				return m.Algorithm
			}
		}
		break // Those of the role take precedence over those of the entity.
	}

	for _, method := range methods[slices.Index(methods, preferred):] {
		if usable(method) {
			return method
		}
	}
	return preferred
}

// publicKeySize returns the size of pub in bits, or 0 if it is not an RSA
// or ECDSA key.
func publicKeySize(pub crypto.PublicKey) int {
	switch pub := pub.(type) {
	case *rsa.PublicKey:
		return pub.N.BitLen()
	case *ecdsa.PublicKey:
		return pub.Params().BitSize
	}
	return 0
}

// allowsKey reports whether the size of pub is within the bounds of m.
func (m *SigningMethod) allowsKey(pub crypto.PublicKey) bool {
	size := publicKeySize(pub)
	return size >= m.MinKeySize && (m.MaxKeySize == 0 || size <= m.MaxKeySize)
}

// listsDigestOf reports whether e lists the digest that signatures made
// with signatureMethod use, or no digest at all.
func (e *Extensions) listsDigestOf(signatureMethod string) bool {
	digest := signatureMethodDigests[signatureMethod]
	return len(e.DigestMethods) == 0 || slices.ContainsFunc(e.DigestMethods, func(m DigestMethod) bool { return m.Algorithm == digest })
}

// DefaultSignatureMethod returns the signature method that suits Key when
// none is configured: one that the metadata of the IDP says it supports, if
// it says so, and that AlgorithmPolicy allows. See
// AlgorithmPolicy.DefaultSignatureMethod. It returns "" if Key is nil or
// cannot make XML signatures.
func (sp *ServiceProvider) DefaultSignatureMethod() string {
	if signerutil.IsNil(sp.Key) {
		return ""
	}
	if pub := sp.Key.Public(); publicKeySize(pub) == 0 && xmldsig.MLDSAMethod(pub) == "" {
		return ""
	}
	var supported []*Extensions
	if sp.IDPMetadata != nil {
		for i := range sp.IDPMetadata.IDPSSODescriptors {
			supported = append(supported, sp.IDPMetadata.IDPSSODescriptors[i].Extensions)
		}
		supported = append(supported, sp.IDPMetadata.Extensions)
	}
	return sp.AlgorithmPolicy.DefaultSignatureMethod(sp.Key.Public(), supported...)
}

// spAlgorithmSupport returns the Extensions of metadata, that of a service
// provider or nil, that may list the algorithms it supports.
func spAlgorithmSupport(metadata *EntityDescriptor) []*Extensions {
	if metadata == nil {
		return nil
	}
	var supported []*Extensions
	for i := range metadata.SPSSODescriptors {
		supported = append(supported, metadata.SPSSODescriptors[i].Extensions)
	}
	return append(supported, metadata.Extensions)
}

// publish adds to extensions, which may be nil, the signature and digest
// algorithms that p allows, in order of preference (Metadata Profile for
// Algorithm Support §2.3 and §2.4), and returns it. SHA-1 is left out even
// if it is accepted, so that peers do not choose it.
func (p *AlgorithmPolicy) publish(extensions *Extensions) *Extensions {
	if p == nil {
		p = &AlgorithmPolicy{}
	}
	if extensions == nil {
		extensions = &Extensions{}
	}
	for _, digest := range []xmlenc.DigestMethod{xmlenc.SHA256, xmlenc.SHA384, xmlenc.SHA512} {
		if checkListed("", p.DigestMethods, digest.Algorithm()) == nil {
			extensions.DigestMethods = append(extensions.DigestMethods, DigestMethod{Algorithm: digest.Algorithm()})
		}
	}
	add := func(minKeySize, maxKeySize int, methods ...string) {
		for _, method := range methods {
			if checkListed("", p.SignatureMethods, method) == nil && checkListed("", p.DigestMethods, signatureMethodDigests[method]) == nil {
				extensions.SigningMethods = append(extensions.SigningMethods, SigningMethod{Algorithm: method, MinKeySize: minKeySize, MaxKeySize: maxKeySize})
			}
		}
	}
	add(p.MinRSAKeySize, 0, dsig.RSASHA256SignatureMethod, dsig.RSASHA384SignatureMethod, dsig.RSASHA512SignatureMethod)
	ecdsaMethods := []string{dsig.ECDSASHA256SignatureMethod, dsig.ECDSASHA384SignatureMethod, dsig.ECDSASHA512SignatureMethod}
	if p.Curves == nil {
		add(0, 0, ecdsaMethods...)
	} else if len(p.Curves) > 0 {
		bySize := func(a, b elliptic.Curve) int { return a.Params().BitSize - b.Params().BitSize }
		add(slices.MinFunc(p.Curves, bySize).Params().BitSize, slices.MaxFunc(p.Curves, bySize).Params().BitSize, ecdsaMethods...)
	}
	if _, supported := xmldsig.MLDSAX509Algorithm(MLDSA87SignatureMethod); supported && p.AllowExperimentalMLDSA {
		add(0, 0, MLDSA87SignatureMethod, MLDSA65SignatureMethod, MLDSA44SignatureMethod)
	}
	return extensions
}

// CheckBlockCipher returns an error if p does not allow encrypting data
// with algorithm.
func (p *AlgorithmPolicy) CheckBlockCipher(algorithm string) error {
	if p == nil {
		return nil
	}
	return checkListed("block cipher", p.BlockCiphers, algorithm)
}

// CheckKeyTransport returns an error if p does not allow encrypting keys
// with algorithm and, for RSA-OAEP, digest, which its mask generation
// function uses too if algorithm permits.
func (p *AlgorithmPolicy) CheckKeyTransport(algorithm, digest string) error {
	return p.checkKeyTransport(algorithm, digest, digest)
}

func (p *AlgorithmPolicy) checkKeyTransport(algorithm, digest, mgfDigest string) error {
	if p == nil {
		return nil
	}
	if err := checkListed("key transport", p.KeyTransports, algorithm); err != nil {
		return err
	}
	if algorithm == algorithmRSA15 {
		return nil // It has no digest.
	}
	if algorithm == algorithmRSAOAEPMGF1P {
		mgfDigest = xmlenc.SHA1.Algorithm()
	}
	if err := checkListed("key transport digest", p.KeyTransportDigests, digest); err != nil {
		return err
	}
	return checkListed("key transport mask generation digest", p.KeyTransportDigests, mgfDigest)
}

// checkEncrypted returns an error if the xenc:EncryptedData el, or an
// xenc:EncryptedData or xenc:EncryptedKey anywhere in el, uses an algorithm
// p does not allow. It reads only the algorithm identifiers: nothing is
// decrypted.
func (p *AlgorithmPolicy) checkEncrypted(el *etree.Element) error {
	if p == nil {
		return nil
	}
	encrypted := el.FindElements(".//EncryptedData")
	if el.Tag == "EncryptedData" {
		encrypted = append(encrypted, el)
	}
	for _, dataEl := range encrypted {
		if err := p.CheckBlockCipher(encryptionAlgorithm(dataEl)); err != nil {
			return err
		}
	}
	for _, keyEl := range el.FindElements(".//EncryptedKey") {
		if algorithm := encryptionAlgorithm(keyEl); algorithm == xmlenc.MLKEM768Algorithm || algorithm == xmlenc.MLKEM1024Algorithm {
			// If ML-KEM is not enabled, there is no key to decrypt this
			// with, but there may be one for another EncryptedKey.
			if p.AllowExperimentalMLKEM {
				if err := p.checkMLKEM(algorithm); err != nil {
					return err
				}
				continue
			}
		}
		// Both are SHA-1 when they are not stated (XML Encryption 1.1 §5.5.2).
		digest, mgfDigest := xmlenc.SHA1.Algorithm(), xmlenc.SHA1.Algorithm()
		if digestEl := keyEl.FindElement("./EncryptionMethod/DigestMethod"); digestEl != nil {
			digest = digestEl.SelectAttrValue("Algorithm", "")
		}
		if mgfEl := keyEl.FindElement("./EncryptionMethod/MGF"); mgfEl != nil {
			mgf := mgfEl.SelectAttrValue("Algorithm", "")
			var ok bool
			if mgfDigest, ok = rsaoaep.MGFDigests[mgf]; !ok {
				mgfDigest = mgf
			}
		}
		if err := p.checkKeyTransport(encryptionAlgorithm(keyEl), digest, mgfDigest); err != nil {
			return err
		}
	}
	return nil
}

// encryptionAlgorithm returns the Algorithm of the EncryptionMethod of el,
// an xenc:EncryptedData or xenc:EncryptedKey.
func encryptionAlgorithm(el *etree.Element) string {
	if methodEl := el.FindElement("./EncryptionMethod"); methodEl != nil {
		return methodEl.SelectAttrValue("Algorithm", "")
	}
	return ""
}

// encrypt encrypts plaintext to cert with encrypter, if p allows the key of
// cert and the algorithms that encrypter turns out to use. cert is nil if
// encrypter does not need it (see encryptionRecipient).
func (p *AlgorithmPolicy) encrypt(encrypter xmlenc.Encrypter, cert *x509.Certificate, plaintext []byte) (*etree.Element, error) {
	if cert != nil {
		if err := p.CheckPublicKey(cert.PublicKey); err != nil {
			return nil, fmt.Errorf("cannot encrypt to the certificate: %w", err)
		}
	}
	encryptedData, err := encrypter.Encrypt(cert, plaintext, nil)
	if err != nil {
		return nil, err
	}
	if err := p.checkEncrypted(encryptedData); err != nil {
		return nil, err
	}
	return encryptedData, nil
}

// restrictEncrypter returns encrypter, one that this package chose, with
// algorithms p allows in place of any it does not: XML Encryption 1.1
// RSA-OAEP with the first digest allowed, and the first block cipher
// allowed. If p allows none, the algorithms are kept, and encrypt refuses
// them.
func (p *AlgorithmPolicy) restrictEncrypter(encrypter xmlenc.RSA) xmlenc.RSA {
	if p == nil {
		return encrypter
	}
	if p.CheckKeyTransport(encrypter.Algorithm(), encrypter.DigestMethod.Algorithm()) != nil {
		for _, candidate := range []xmlenc.RSA{xmlenc.OAEP_SHA256(), xmlenc.OAEP_SHA384(), xmlenc.OAEP_SHA512()} {
			if p.CheckKeyTransport(candidate.Algorithm(), candidate.DigestMethod.Algorithm()) == nil {
				candidate.BlockCipher = encrypter.BlockCipher
				encrypter = candidate
				break
			}
		}
	}
	if p.CheckBlockCipher(encrypter.BlockCipher.Algorithm()) != nil {
		for _, blockCipher := range identifierBlockCiphers {
			if p.CheckBlockCipher(blockCipher.Algorithm()) == nil {
				encrypter.BlockCipher = blockCipher
				break
			}
		}
	}
	return encrypter
}

// defaultEncrypter returns the Encrypter to use when none is configured, for
// a recipient whose metadata lists methods for its encryption key.
//
// If methods lists key transport algorithms, it uses the first that it can
// and that p allows, and if methods lists block ciphers, that of
// listedBlockCipher. It returns an error if there is none: what is listed is
// what the recipient supports (Metadata Profile for Algorithm Support §2.5).
//
// If methods lists none of a kind, which says nothing about what is
// supported, it uses RSA-OAEP-MGF1P with a SHA-1 digest, which all
// implementations support, or blockCipher, or what p allows instead (see
// restrictEncrypter).
func (p *AlgorithmPolicy) defaultEncrypter(methods []EncryptionMethod, blockCipher xmlenc.BlockCipher) (xmlenc.RSA, error) {
	encrypter := xmlenc.OAEP()
	encrypter.DigestMethod = xmlenc.SHA1
	encrypter.BlockCipher = blockCipher
	encrypter = p.restrictEncrypter(encrypter)

	if listed := listedMethods(methods, rsaoaep.IsKeyTransport); listed != nil {
		keyTransport, ok := p.listedKeyTransport(listed)
		if !ok {
			return xmlenc.RSA{}, errNoneUsable("key transport algorithm", listed)
		}
		keyTransport.BlockCipher = encrypter.BlockCipher
		encrypter = keyTransport
	}
	if listed := listedMethods(methods, isBlockCipher); listed != nil {
		if encrypter.BlockCipher = p.listedBlockCipher(listed); encrypter.BlockCipher == nil {
			return xmlenc.RSA{}, errNoneUsable("block cipher", listed)
		}
	}
	return encrypter, nil
}

// listedMethods returns those of methods whose algorithm is of a kind.
func listedMethods(methods []EncryptionMethod, isKind func(algorithm string) bool) []EncryptionMethod {
	var listed []EncryptionMethod
	for _, m := range methods {
		if isKind(m.Algorithm) {
			listed = append(listed, m)
		}
	}
	return listed
}

// isBlockCipher reports whether algorithm is known to be a block cipher.
func isBlockCipher(algorithm string) bool {
	return algorithm == xmlenc.TripleDES.Algorithm() ||
		slices.ContainsFunc(identifierBlockCiphers, func(b xmlenc.BlockCipher) bool { return b.Algorithm() == algorithm })
}

// errNoneUsable returns the error for a recipient whose metadata lists only
// algorithms of a kind that cannot be used.
func errNoneUsable(kind string, listed []EncryptionMethod) error {
	names := make([]string, 0, len(listed))
	for _, m := range listed {
		name := m.Algorithm
		if m.DigestMethod != "" {
			name += " with digest " + m.DigestMethod
		}
		if m.MGF != "" {
			name += " with mask generation function " + m.MGF
		}
		names = append(names, name)
	}
	return classify(fmt.Errorf("no %s that the recipient's metadata lists for its encryption key is both supported and allowed by the algorithm policy: it lists %q", kind, names), ErrUnsupported)
}

// listedKeyTransport returns the first key transport that methods lists,
// which is in order of preference, and that p allows, and reports whether
// there is one.
func (p *AlgorithmPolicy) listedKeyTransport(methods []EncryptionMethod) (xmlenc.RSA, bool) {
	allowed := func(algorithm, digest string) bool { return p.CheckKeyTransport(algorithm, digest) == nil }
	for _, m := range methods {
		if encrypter, ok := rsaoaep.Encrypter(m.Algorithm, m.DigestMethod, m.MGF, allowed); ok {
			return encrypter, true
		}
	}
	return xmlenc.RSA{}, false
}

// listedBlockCipher returns the first of identifierBlockCiphers that
// methods lists and p allows, or nil.
func (p *AlgorithmPolicy) listedBlockCipher(methods []EncryptionMethod) xmlenc.BlockCipher {
	for _, blockCipher := range identifierBlockCiphers {
		listed := slices.ContainsFunc(methods, func(m EncryptionMethod) bool { return m.Algorithm == blockCipher.Algorithm() })
		if listed && p.CheckBlockCipher(blockCipher.Algorithm()) == nil {
			return blockCipher
		}
	}
	return nil
}

// encryptionMethods returns those of methods, which this package publishes
// in metadata, that p allows. If p limits the digests of RSA-OAEP, the XML
// Encryption 1.1 form is listed once for each it allows.
func (p *AlgorithmPolicy) encryptionMethods(methods []EncryptionMethod) []EncryptionMethod {
	if p == nil {
		return methods
	}
	var allowed []EncryptionMethod
	for _, m := range methods {
		switch {
		case m.Algorithm == algorithmRSAOAEP11 && p.KeyTransportDigests != nil:
			for _, digest := range []xmlenc.DigestMethod{xmlenc.SHA256, xmlenc.SHA384, xmlenc.SHA512, xmlenc.SHA1} {
				if p.CheckKeyTransport(m.Algorithm, digest.Algorithm()) == nil {
					m.DigestMethod, m.MGF = digest.Algorithm(), rsaoaep.MGF(digest.Algorithm())
					allowed = append(allowed, m)
				}
			}
		case m.Algorithm == algorithmRSAOAEP11:
			if checkListed("", p.KeyTransports, m.Algorithm) == nil {
				allowed = append(allowed, m)
			}
		case m.Algorithm == algorithmRSAOAEPMGF1P:
			if p.CheckKeyTransport(m.Algorithm, xmlenc.SHA1.Algorithm()) == nil {
				allowed = append(allowed, m)
			}
		case p.CheckBlockCipher(m.Algorithm) == nil:
			allowed = append(allowed, m)
		}
	}
	return allowed
}

// decryptionKeys returns those of keys that p allows, or an error if it
// allows none.
func (p *AlgorithmPolicy) decryptionKeys(keys []namedDecryptionKey) ([]namedDecryptionKey, error) {
	allowed := make([]namedDecryptionKey, 0, len(keys))
	var refused []error
	for _, k := range keys {
		// Keys that cannot decrypt are reported when they are used.
		if key, ok := k.key.(*rsa.PrivateKey); ok && key != nil {
			if err := p.CheckPublicKey(&key.PublicKey); err != nil {
				refused = append(refused, fmt.Errorf("%s: %w", k.name, err))
				continue
			}
		}
		if key, ok := k.key.(crypto.Decapsulator); ok {
			algorithm, err := xmlenc.MLKEMAlgorithm(key.Encapsulator())
			if err == nil {
				err = p.checkMLKEM(algorithm)
			}
			if err != nil {
				refused = append(refused, fmt.Errorf("%s: %w", k.name, err))
				continue
			}
		}
		allowed = append(allowed, k)
	}
	if len(allowed) == 0 {
		return nil, fmt.Errorf("no decryption key can be used: %w", errors.Join(refused...))
	}
	return allowed, nil
}

// signaturePolicy is what the signatures that a ServiceProvider or
// IdentityProvider verifies must satisfy.
type signaturePolicy struct {
	rejectSHA1 bool
	algorithms *AlgorithmPolicy
}

func (sp *ServiceProvider) signaturePolicy() signaturePolicy {
	return signaturePolicy{sp.RejectSHA1Signatures, sp.AlgorithmPolicy}
}

func (idp *IdentityProvider) signaturePolicy() signaturePolicy {
	return signaturePolicy{idp.RejectSHA1Signatures, idp.AlgorithmPolicy}
}

// checkSigAlg returns an error if p does not allow sigAlg, the SigAlg of an
// HTTP-Redirect or HTTP-POST-SimpleSign message.
func (p signaturePolicy) checkSigAlg(sigAlg string) error {
	if err := checkSigAlgNotSHA1(p.rejectSHA1, sigAlg); err != nil {
		return err
	}
	if err := p.algorithms.checkExperimental(sigAlg); err != nil {
		return err
	}
	if p.algorithms == nil {
		return nil
	}
	return checkListed("signature method", p.algorithms.SignatureMethods, sigAlg)
}

// checkXMLSignature returns an error if p does not allow an algorithm that
// the ds:Signature sigEl uses. As in checkXMLSignatureNotSHA1, every
// SignatureMethod and DigestMethod in sigEl is checked, wherever it is.
func (p signaturePolicy) checkXMLSignature(sigEl *etree.Element) error {
	if err := checkXMLSignatureNotSHA1(p.rejectSHA1, sigEl); err != nil {
		return err
	}
	if sigEl == nil {
		return nil
	}
	for _, el := range sigEl.FindElements(".//SignatureMethod") {
		for _, attr := range el.Attr {
			if attr.Key != "Algorithm" {
				continue
			}
			if err := p.algorithms.checkExperimental(attr.Value); err != nil {
				return err
			}
		}
	}
	if p.algorithms == nil {
		return nil
	}
	for _, check := range []struct {
		path, kind string
		allowed    []string
	}{
		{".//SignatureMethod", "signature method", p.algorithms.SignatureMethods},
		{".//DigestMethod", "digest method", p.algorithms.DigestMethods},
	} {
		for _, el := range sigEl.FindElements(check.path) {
			for _, attr := range el.Attr {
				if attr.Key != "Algorithm" {
					continue
				}
				if err := checkListed(check.kind, check.allowed, attr.Value); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// checkEnvelopedSignature is checkXMLSignature for the ds:Signature child
// of el. An element without one passes.
func (p signaturePolicy) checkEnvelopedSignature(el *etree.Element) error {
	sigEl, err := findChild(el, dsig.Namespace, "Signature")
	if err != nil {
		return err
	}
	return p.checkXMLSignature(sigEl)
}

// signingCerts returns those of certs, the certificates that a signature
// may be made with, whose keys p allows, or an error if it allows none. If
// err is not nil it returns that, so that it can wrap a call that returns
// certificates.
func (p signaturePolicy) signingCerts(certs []*x509.Certificate, err error) ([]*x509.Certificate, error) {
	if err != nil || p.algorithms == nil {
		return certs, err
	}
	allowed := make([]*x509.Certificate, 0, len(certs))
	var refused []error
	for _, cert := range certs {
		if err := p.algorithms.CheckPublicKey(cert.PublicKey); err != nil {
			refused = append(refused, err)
			continue
		}
		allowed = append(allowed, cert)
	}
	if len(allowed) == 0 && len(refused) > 0 {
		return nil, fmt.Errorf("no signing certificate can be used: %w", errors.Join(refused...))
	}
	return allowed, nil
}
