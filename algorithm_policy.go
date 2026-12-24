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

	"github.com/crewjam/saml/internal/signerutil"
	"github.com/crewjam/saml/internal/xmldsig"
	"github.com/crewjam/saml/xmlenc"
)

const (
	algorithmRSAOAEPMGF1P = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"
	algorithmRSAOAEP11    = "http://www.w3.org/2009/xmlenc11#rsa-oaep"
	algorithmRSA15        = "http://www.w3.org/2001/04/xmlenc#rsa-1_5"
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
//
// # How an algorithm is chosen
//
// The order of a list does not matter. When a signature method, a key
// transport algorithm or a block cipher is not configured, it is chosen for
// each peer in the same way:
//
//   - The candidates are the algorithms that the policy allows and that the
//     peer's metadata lists: its alg:SigningMethod and alg:DigestMethod
//     extensions, and the EncryptionMethods of its encryption key (SAML V2.0
//     Metadata Profile for Algorithm Support). A peer that lists no
//     algorithm of a kind says nothing about that kind.
//   - Of the candidates, the strongest is used, not the one that the peer
//     lists first. A longer digest comes before a shorter one: SHA-512,
//     SHA-384, then SHA-256. To encrypt, XML Encryption 1.1 RSA-OAEP comes
//     before RSA-OAEP-MGF1P, AES-GCM before AES-CBC, and a longer AES key
//     before a shorter one. A digest that leaves no room for the content
//     key in a small RSA key is passed over.
//   - If there is no candidate, what the peer lists is set aside, and the
//     algorithm is the default if the policy allows it, and otherwise the
//     strongest that the policy allows. The peer may refuse it.
//   - Nothing is signed or encrypted with an algorithm that the policy does
//     not allow, whether it was chosen or configured, as with
//     SignatureMethod or AssertionEncrypter. If the policy allows none that
//     can be used, the operation fails.
//
// The defaults are those from before there were policies: to sign, SHA-256,
// or SHA-384 with a P-384 key and SHA-512 with a P-521 key, and to encrypt,
// RSA-OAEP-MGF1P with SHA-1 and, for assertions, AES-128-CBC. So a peer whose
// metadata lists nothing newer gets what it always did. Package
// x/samlidp chooses in the same way but has stricter defaults, and refuses
// to encrypt where this package falls back.
//
// Metadata lists only the encryption algorithms that the policy allows, with
// the digests of key transport if KeyTransportDigests limits them, and with
// PublishAlgorithms the signature algorithms too, so that a peer that reads
// it chooses algorithms that are accepted. They are listed from the
// strongest to the weakest, the order in which this package chooses them,
// so that a peer that takes the first it supports chooses as this package
// would.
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
	// SHA-384 has two identifiers, xmlenc.SHA384.Algorithm() and
	// http://www.w3.org/2001/04/xmlenc#sha384: listing either allows both.
	//
	// When it is set, the metadata lists each key transport algorithm once
	// for each digest that is accepted, in a ds:DigestMethod and, for
	// http://www.w3.org/2009/xmlenc11#rsa-oaep, an xenc11:MGF (see
	// EncryptionMethod). A peer that does not read them may encrypt with
	// another digest, such as SHA-1, and is then refused: configure the
	// digest there.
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
// Many identity providers sign with SHA-256, and are refused. So are those
// that encrypt the key of an assertion with RSA-OAEP-MGF1P or with a SHA-1
// or SHA-256 digest, as many do unless they are configured otherwise or read
// the digests that the metadata lists.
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

// best returns which of ranked, a kind of algorithm in this package's order
// of preference, to use with a peer: the first that the policy allows and
// the peer's metadata lists. If there is none, because the peer lists no
// algorithm of the kind or none that can be used, it is fallback if the
// policy allows it, and otherwise the first of ranked that the policy
// allows. If the policy allows none it is fallback, which the caller's check
// against the policy then refuses: best chooses, and does not enforce.
func best[T any](ranked []T, fallback T, allowed, listed func(T) bool) T {
	for _, candidate := range ranked {
		if allowed(candidate) && listed(candidate) {
			return candidate
		}
	}
	if allowed(fallback) {
		return fallback
	}
	for _, candidate := range ranked {
		if allowed(candidate) {
			return candidate
		}
	}
	return fallback
}

// rankedSignatureMethods returns the signature methods for the key whose
// public key is pub, from the strongest to the weakest: SHA-512, SHA-384 and
// SHA-256. SHA-1 is not among them.
func rankedSignatureMethods(pub crypto.PublicKey) []string {
	if _, ok := pub.(*ecdsa.PublicKey); ok {
		return []string{dsig.ECDSASHA512SignatureMethod, dsig.ECDSASHA384SignatureMethod, dsig.ECDSASHA256SignatureMethod}
	}
	return []string{dsig.RSASHA512SignatureMethod, dsig.RSASHA384SignatureMethod, dsig.RSASHA256SignatureMethod}
}

// DefaultSignatureMethod returns the signature method to use with the key
// whose public key is pub when none is configured. supported is the
// Extensions of the metadata of the peer that will verify the signature:
// that of its role, then that of its entity. Nil ones are ignored.
//
// Of the methods that p allows and that the peer lists (Metadata Profile
// for Algorithm Support §2.5), it is the strongest: the one with SHA-512,
// then SHA-384, then SHA-256. The order in which the peer lists them is not
// used. SHA-1 is never chosen.
//
// What the peer lists is the first of supported that lists any algorithm,
// so that the role takes precedence over the entity. A peer that lists
// nothing, or no method that p allows, says nothing that can be used. The
// method is then the one that has always been the default, if p allows it:
// SHA-256 for RSA and P-256, SHA-384 for P-384 and SHA-512 for P-521.
// Otherwise it is the strongest that p allows, and a peer that listed others
// may refuse it.
//
// If p allows no method for the key, DefaultSignatureMethod returns the
// default one, which CheckSigner refuses: nothing is signed with a method
// that p does not allow.
//
// An ML-DSA key has only one method.
func (p *AlgorithmPolicy) DefaultSignatureMethod(pub crypto.PublicKey, supported ...*Extensions) string {
	if method := xmldsig.MLDSAMethod(pub); method != "" {
		return method
	}
	allowed := func(method string) bool { return p.CheckSigner(pub, method) == nil }
	listed := func(string) bool { return false }
	for _, ext := range supported {
		if ext != nil && len(ext.SigningMethods)+len(ext.DigestMethods) > 0 {
			listed = func(method string) bool { return ext.listsSignatureMethod(method, pub) }
			break // Those of the role take precedence over those of the entity.
		}
	}
	return best(rankedSignatureMethods(pub), defaultSignatureMethod(pub), allowed, listed)
}

// listsSignatureMethod reports whether e, which lists signature methods or
// digests, lists signatureMethod for the key whose public key is pub, and
// its digest. If e lists only digests, any signature method with one of them
// will do.
func (e *Extensions) listsSignatureMethod(signatureMethod string, pub crypto.PublicKey) bool {
	if !e.listsDigestOf(signatureMethod) {
		return false
	}
	return len(e.SigningMethods) == 0 || slices.ContainsFunc(e.SigningMethods, func(m SigningMethod) bool {
		return m.Algorithm == signatureMethod && m.allowsKey(pub)
	})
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
// none is configured: the strongest of those that AlgorithmPolicy allows
// and that the metadata of the IDP says it supports, if it says so. See AlgorithmPolicy.DefaultSignatureMethod. It returns "" if Key is nil or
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
// algorithms that p allows, from the strongest to the weakest, which is the
// order of preference (Metadata Profile for Algorithm Support §2.4), and
// returns it. SHA-1 is left out even
// if it is accepted, so that peers do not choose it.
func (p *AlgorithmPolicy) publish(extensions *Extensions) *Extensions {
	if p == nil {
		p = &AlgorithmPolicy{}
	}
	if extensions == nil {
		extensions = &Extensions{}
	}
	for _, digest := range []xmlenc.DigestMethod{xmlenc.SHA512, xmlenc.SHA384, xmlenc.SHA256} {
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
	add(p.MinRSAKeySize, 0, dsig.RSASHA512SignatureMethod, dsig.RSASHA384SignatureMethod, dsig.RSASHA256SignatureMethod)
	ecdsaMethods := []string{dsig.ECDSASHA512SignatureMethod, dsig.ECDSASHA384SignatureMethod, dsig.ECDSASHA256SignatureMethod}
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
	if err := p.checkKeyTransportDigest("key transport digest", digest); err != nil {
		return err
	}
	return p.checkKeyTransportDigest("key transport mask generation digest", mgfDigest)
}

// algorithmXMLEncSHA384 is the identifier of SHA-384 in XML Encryption 1.1
// §5.8.3. xmlenc.SHA384 has the one of RFC 4051.
const algorithmXMLEncSHA384 = "http://www.w3.org/2001/04/xmlenc#sha384"

// checkKeyTransportDigest returns an error if p.KeyTransportDigests does not
// allow digest, under either identifier if it is SHA-384.
func (p *AlgorithmPolicy) checkKeyTransportDigest(kind, digest string) error {
	err := checkListed(kind, p.KeyTransportDigests, digest)
	switch {
	case err != nil && digest == xmlenc.SHA384.Algorithm() && slices.Contains(p.KeyTransportDigests, algorithmXMLEncSHA384),
		err != nil && digest == algorithmXMLEncSHA384 && slices.Contains(p.KeyTransportDigests, xmlenc.SHA384.Algorithm()):
		return nil
	}
	return err
}

// mgfDigests maps the identifiers of mask generation functions to those of
// the digest algorithms they use.
var mgfDigests = map[string]string{
	"http://www.w3.org/2009/xmlenc11#mgf1sha1":   xmlenc.SHA1.Algorithm(),
	"http://www.w3.org/2009/xmlenc11#mgf1sha256": xmlenc.SHA256.Algorithm(),
	"http://www.w3.org/2009/xmlenc11#mgf1sha384": xmlenc.SHA384.Algorithm(),
	"http://www.w3.org/2009/xmlenc11#mgf1sha512": xmlenc.SHA512.Algorithm(),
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
			if mgfDigest, ok = mgfDigests[mgf]; !ok {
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

// rankedKeyTransports returns the RSA key transports that this package
// chooses from and lists in metadata, from the strongest to the weakest: XML
// Encryption 1.1 RSA-OAEP, whose mask generation function uses the digest
// too, with SHA-512, SHA-384 and SHA-256, and then RSA-OAEP-MGF1P, whose
// mask generation function is always SHA-1, with the same digests and with
// SHA-1. RSA PKCS#1 v1.5 is not among them. The BlockCipher of each is not
// set.
func rankedKeyTransports() []xmlenc.RSA {
	mgf1p := func(digest xmlenc.DigestMethod) xmlenc.RSA {
		encrypter := xmlenc.OAEP()
		encrypter.DigestMethod = digest
		return encrypter
	}
	ranked := []xmlenc.RSA{
		xmlenc.OAEP_SHA512(), xmlenc.OAEP_SHA384(), xmlenc.OAEP_SHA256(),
		mgf1p(xmlenc.SHA512), mgf1p(xmlenc.SHA384), mgf1p(xmlenc.SHA256), mgf1p(xmlenc.SHA1),
	}
	for i := range ranked {
		ranked[i].BlockCipher = nil
	}
	return ranked
}

// keyTransportFits reports whether encrypter, an RSA-OAEP key transport, can
// encrypt an AES-256 key to the key of recipient: the digest takes up room
// that a small RSA key does not have (RFC 8017 §7.1.1). A 1024-bit key has
// room only for SHA-1 and SHA-256. It reports true if recipient is nil or
// its key is not an RSA key.
func keyTransportFits(encrypter xmlenc.RSA, recipient *x509.Certificate) bool {
	if recipient == nil {
		return true
	}
	pub, ok := recipient.PublicKey.(*rsa.PublicKey)
	return !ok || pub.Size() >= 2*encrypter.DigestMethod.Hash().Size()+2+xmlenc.AES256GCM.KeySize()
}

// sameDigest reports whether a and b identify the same digest algorithm.
// SHA-384 has two identifiers (see algorithmXMLEncSHA384).
func sameDigest(a, b string) bool {
	isSHA384 := func(s string) bool { return s == xmlenc.SHA384.Algorithm() || s == algorithmXMLEncSHA384 }
	return a == b || isSHA384(a) && isSHA384(b)
}

// ListsKeyTransport reports whether m says that the entity supports the
// RSA-OAEP key transport algorithm with digest, the identifier of a digest
// algorithm, both as its digest and, if algorithm is
// http://www.w3.org/2009/xmlenc11#rsa-oaep, in its mask generation function.
//
// An m that names no digest lists every digest with
// http://www.w3.org/2009/xmlenc11#rsa-oaep. With
// http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p it lists only SHA-1, the
// digest that every implementation of that algorithm supports. An m that
// names no mask generation function lists the one that uses digest.
func (m EncryptionMethod) ListsKeyTransport(algorithm, digest string) bool {
	if m.Algorithm != algorithm || algorithm != algorithmRSAOAEP11 && algorithm != algorithmRSAOAEPMGF1P {
		return false
	}
	switch {
	case m.DigestAlgorithm != "":
		if !sameDigest(m.DigestAlgorithm, digest) {
			return false
		}
	case algorithm == algorithmRSAOAEPMGF1P && digest != xmlenc.SHA1.Algorithm():
		return false
	}
	if algorithm == algorithmRSAOAEP11 && m.MGFAlgorithm != "" {
		return sameDigest(mgfDigests[m.MGFAlgorithm], digest)
	}
	return true
}

// chooseEncrypter returns the Encrypter for a peer whose metadata lists
// methods for its encryption key, the key of recipient, when none is
// configured. recipient may be nil.
//
// The key transport is the first of rankedKeyTransports that p allows, that
// methods lists (see EncryptionMethod.ListsKeyTransport) and that the key of
// recipient has room for (see keyTransportFits), and the block cipher is the
// first of rankedBlockCiphers that p allows and methods lists. When methods
// lists none that can be used, or none at all, they are RSA-OAEP-MGF1P with
// a SHA-1 digest, which every implementation supports, and fallbackCipher,
// or, if p does not allow those, the first that it does allow. If p allows
// none, they are kept, and encrypt refuses them.
func (p *AlgorithmPolicy) chooseEncrypter(methods []EncryptionMethod, recipient *x509.Certificate, fallbackCipher xmlenc.BlockCipher) xmlenc.RSA {
	keyTransports := rankedKeyTransports()
	encrypter := best(keyTransports, keyTransports[len(keyTransports)-1],
		func(e xmlenc.RSA) bool {
			return p.CheckKeyTransport(e.Algorithm(), e.DigestMethod.Algorithm()) == nil && keyTransportFits(e, recipient)
		},
		func(e xmlenc.RSA) bool {
			return slices.ContainsFunc(methods, func(m EncryptionMethod) bool {
				return m.ListsKeyTransport(e.Algorithm(), e.DigestMethod.Algorithm())
			})
		})
	encrypter.BlockCipher = best(rankedBlockCiphers, fallbackCipher,
		func(c xmlenc.BlockCipher) bool { return p.CheckBlockCipher(c.Algorithm()) == nil },
		func(c xmlenc.BlockCipher) bool {
			return slices.ContainsFunc(methods, func(m EncryptionMethod) bool { return m.Algorithm == c.Algorithm() })
		})
	return encrypter
}

// mgfAlgorithms maps the identifiers of digest algorithms to those of the
// mask generation functions that use them: the reverse of mgfDigests.
var mgfAlgorithms = func() map[string]string {
	rv := make(map[string]string, len(mgfDigests))
	for mgf, digest := range mgfDigests {
		rv[digest] = mgf
	}
	return rv
}()

// encryptionMethods returns the EncryptionMethods to publish in metadata
// for an RSA encryption key: the block ciphers and then the key transport
// algorithms that p allows, each from the strongest to the weakest, which is
// the order in which this package chooses them (see rankedBlockCiphers and
// rankedKeyTransports), as the Metadata Profile for Algorithm Support §2.3
// requires. The AES-CBC ciphers are listed only if cbc is set.
//
// If p does not limit the digests of key transport, the key transport
// algorithms are listed without one. If it does, they are listed once for
// each digest that it allows, so that a peer that reads the metadata does
// not choose a digest that would be refused.
func (p *AlgorithmPolicy) encryptionMethods(cbc bool) []EncryptionMethod {
	var methods []EncryptionMethod
	for _, blockCipher := range rankedBlockCiphers {
		algorithm := blockCipher.Algorithm()
		if (cbc || !cbcAlgorithms[algorithm]) && p.CheckBlockCipher(algorithm) == nil {
			methods = append(methods, EncryptionMethod{Algorithm: algorithm})
		}
	}
	if p == nil || p.KeyTransportDigests == nil {
		for _, algorithm := range []string{algorithmRSAOAEP11, algorithmRSAOAEPMGF1P} {
			if p == nil || checkListed("", p.KeyTransports, algorithm) == nil {
				methods = append(methods, EncryptionMethod{Algorithm: algorithm})
			}
		}
		return methods
	}
	for _, keyTransport := range rankedKeyTransports() {
		algorithm, digest := keyTransport.Algorithm(), keyTransport.DigestMethod.Algorithm()
		if p.CheckKeyTransport(algorithm, digest) != nil {
			continue
		}
		method := EncryptionMethod{Algorithm: algorithm, DigestAlgorithm: digest}
		if algorithm == algorithmRSAOAEP11 {
			method.MGFAlgorithm = mgfAlgorithms[digest]
		}
		methods = append(methods, method)
	}
	return methods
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
