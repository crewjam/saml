package saml

import (
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/xml"
	"log"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/crewjam/saml/xmlenc"
)

// refusingPolicies each refuse what the tests sign, with 1024- to 2048-bit
// RSA keys and RSA-SHA256.
var refusingPolicies = map[string]*AlgorithmPolicy{
	"key size":         {MinRSAKeySize: 4096},
	"signature method": {SignatureMethods: []string{dsig.RSASHA512SignatureMethod}},
}

func TestAlgorithmPolicyKeys(t *testing.T) {
	small := &rsa.PublicKey{N: mustKey(t, 1024).N, E: 65537}
	p256, _ := ecdsaTestKey(t, elliptic.P256())
	p384, _ := ecdsaTestKey(t, elliptic.P384())

	assert.Check(t, (*AlgorithmPolicy)(nil).CheckPublicKey(small))
	assert.Check(t, (&AlgorithmPolicy{}).CheckPublicKey(small))
	assert.Check(t, (&AlgorithmPolicy{MinRSAKeySize: 1024}).CheckPublicKey(small))
	assert.Check(t, is.ErrorIs((&AlgorithmPolicy{MinRSAKeySize: 1025}).CheckPublicKey(small), ErrUnsupported))
	assert.Check(t, (&AlgorithmPolicy{MinRSAKeySize: 4096}).CheckPublicKey(p256.Public()))
	assert.Check(t, CNSA1AlgorithmPolicy().CheckPublicKey(p384.Public()))
	assert.Check(t, is.ErrorIs(CNSA1AlgorithmPolicy().CheckPublicKey(p256.Public()), ErrUnsupported))
	assert.Check(t, is.ErrorIs((&AlgorithmPolicy{Curves: []elliptic.Curve{}}).CheckPublicKey(p384.Public()), ErrUnsupported))

	// The default signature method is one the policy allows.
	assert.Check(t, is.Equal(CNSA1AlgorithmPolicy().DefaultSignatureMethod(p384.Public()), dsig.ECDSASHA384SignatureMethod))
	assert.Check(t, is.Equal((&AlgorithmPolicy{DigestMethods: []string{xmlenc.SHA512.Algorithm()}}).DefaultSignatureMethod(small), dsig.RSASHA512SignatureMethod))
	assert.Check(t, is.Equal((*AlgorithmPolicy)(nil).DefaultSignatureMethod(small), dsig.RSASHA256SignatureMethod))
}

func mustKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	assert.NilError(t, err)
	return key
}

// rsaTestKey returns a 2048-bit key: RSA-OAEP with SHA-384 cannot encrypt an
// AES-256 key to the 1024-bit one of other tests.
func rsaTestKey(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key := mustKey(t, 2048)
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	assert.NilError(t, err)
	cert, err := x509.ParseCertificate(der)
	assert.NilError(t, err)
	return key, cert
}

func TestAlgorithmPolicySigning(t *testing.T) {
	key, cert := ecdsaTestKey(t, elliptic.P256())
	policy := CNSA1AlgorithmPolicy()
	_, err := (&ServiceProvider{Key: key, Certificate: cert, SignatureMethod: dsig.ECDSASHA384SignatureMethod, AlgorithmPolicy: policy}).SignedMetadata()
	assert.Check(t, is.ErrorIs(err, ErrUnsupported))
	_, err = (&IdentityProvider{Signer: key, Certificate: cert, AlgorithmPolicy: policy}).SignedMetadata()
	assert.Check(t, is.ErrorIs(err, ErrUnsupported))

	key, cert = ecdsaTestKey(t, elliptic.P384())
	_, err = (&ServiceProvider{Key: key, Certificate: cert, SignatureMethod: dsig.ECDSASHA256SignatureMethod, AlgorithmPolicy: policy}).SignedMetadata()
	assert.Check(t, is.ErrorIs(err, ErrUnsupported))
	signed, err := (&IdentityProvider{Signer: key, Certificate: cert, AlgorithmPolicy: policy}).SignedMetadata()
	assert.NilError(t, err)

	_, err = VerifyMetadataSignatureWithPolicy(elementBytes(t, signed), []*x509.Certificate{cert}, policy)
	assert.Check(t, err)
	for name, policy := range map[string]*AlgorithmPolicy{
		"curve":  {Curves: []elliptic.Curve{elliptic.P256()}},
		"method": {SignatureMethods: []string{dsig.ECDSASHA512SignatureMethod}},
		"digest": {DigestMethods: []string{xmlenc.SHA512.Algorithm()}},
	} {
		_, err = VerifyMetadataSignatureWithPolicy(elementBytes(t, signed), []*x509.Certificate{cert}, policy)
		assert.Check(t, is.ErrorIs(err, ErrUnsupported), name)
		assert.Check(t, is.ErrorIs(err, ErrInvalidSignature), name)
	}
}

// Every kind of signature that the SP verifies is subject to the policy.
func TestSPAlgorithmPolicyVerifying(t *testing.T) {
	e := spcovSetup(t)
	unsigned := e.unsignedLogoutResponse(t)
	receive := map[string]func(t *testing.T) error{
		"assertion": func(t *testing.T) error {
			responseEl := e.response().Element()
			responseEl.AddChild(signWithMethod(t, e.idpKey, e.idpCert, e.assertion().Element(), dsig.RSASHA256SignatureMethod))
			_, err := e.sp.ParseXMLResponse(spcovSerialize(t, responseEl), []string{spcovRequestID}, e.sp.AcsURL)
			return err
		},
		"redirect": func(t *testing.T) error {
			q := redirectQuery{param: "SAMLResponse", xml: unsigned, sigAlg: dsig.RSASHA256SignatureMethod, key: e.idpKey}
			return e.sp.ValidateLogoutResponseRequest(redirectRequest(e.sp, q.build(t)))
		},
		"simplesign": func(t *testing.T) error {
			m := simpleSignMsg{param: "SAMLResponse", xml: unsigned, sigAlg: dsig.RSASHA256SignatureMethod, key: e.idpKey}
			return e.sp.ValidateLogoutResponseRequest(simpleSignPost(t, e.sp.SloURL.String(), m.values(t)))
		},
		"soap": func(t *testing.T) error {
			_, err := e.sp.ValidateSOAPLogoutRequest(soapPost(e.sp.SloURL.String(), e.idpSignedSOAPLogoutRequest(t, e.logoutRequest())))
			return err
		},
	}
	for name, receive := range receive {
		t.Run(name, func(t *testing.T) {
			e.sp.AlgorithmPolicy = &AlgorithmPolicy{MinRSAKeySize: 1024, SignatureMethods: []string{dsig.RSASHA256SignatureMethod}}
			assert.NilError(t, receive(t))
			for name, policy := range refusingPolicies {
				e.sp.AlgorithmPolicy = policy
				err := receive(t)
				assert.Assert(t, err != nil, name)
				if invalid, ok := err.(*InvalidResponseError); ok {
					err = invalid.PrivateErr
				}
				assert.Check(t, is.ErrorIs(err, ErrUnsupported), name)
			}
		})
	}
}

// Every kind of signature that the IdP verifies is subject to the policy.
func TestIDPAlgorithmPolicyVerifying(t *testing.T) {
	t.Run("AuthnRequest", func(t *testing.T) {
		test := newSignedAuthnRequestTest(t)
		request := map[string]func(t *testing.T) *http.Request{
			"redirect": func(t *testing.T) *http.Request {
				u, err := test.SP.MakeRedirectAuthenticationRequest("relay")
				assert.NilError(t, err)
				r, err := http.NewRequest(http.MethodGet, u.String(), nil)
				assert.NilError(t, err)
				return r
			},
			"post": func(t *testing.T) *http.Request {
				req, err := test.SP.MakeAuthenticationRequest(test.IDP.SSOURL.String(), HTTPPostBinding, HTTPPostBinding)
				assert.NilError(t, err)
				return postForm(t, req.Post("relay"))
			},
		}
		for binding, request := range request {
			test.IDP.AlgorithmPolicy = nil
			_, err := validateAuthnRequest(t, test, request(t))
			assert.NilError(t, err, binding)
			for name, policy := range refusingPolicies {
				test.IDP.AlgorithmPolicy = policy
				_, err := validateAuthnRequest(t, test, request(t))
				assert.Check(t, is.ErrorIs(err, ErrUnsupported), "%s: %s", binding, name)
			}
		}
	})
	t.Run("ValidateSPSignedElement", func(t *testing.T) {
		test := newSignedAuthnRequestTest(t)
		req, err := test.SP.MakeAuthenticationRequest(test.IDP.SSOURL.String(), HTTPPostBinding, HTTPPostBinding)
		assert.NilError(t, err)
		doc := etree.NewDocument()
		assert.NilError(t, doc.ReadFromBytes(spcovSerialize(t, req.Element())))
		_, err = test.IDP.ValidateSPSignedElement(doc.Root(), test.SP.Metadata())
		assert.NilError(t, err)
		for name, policy := range refusingPolicies {
			test.IDP.AlgorithmPolicy = policy
			_, err = test.IDP.ValidateSPSignedElement(doc.Root(), test.SP.Metadata())
			assert.Check(t, is.ErrorIs(err, ErrUnsupported), name)
		}
	})
	for _, binding := range []string{HTTPRedirectBinding, HTTPPostBinding, HTTPPostSimpleSignBinding} {
		t.Run("LogoutResponse "+binding, func(t *testing.T) {
			for name, policy := range refusingPolicies {
				pt := newPropagationTest(t)
				pt.login(t, pt.sps[0], pt.sps[1])
				w := pt.startLogout("")
				pt.keepCookies(w)
				r := next(t, w)
				sp := pt.spForURL(r.URL)
				req, err := sp.ValidateLogoutRequest(r)
				assert.NilError(t, err)
				var response *http.Request
				if binding == HTTPPostSimpleSignBinding {
					form, err := sp.makeUnsignedLogoutResponse(pt.idp.LogoutURL.String(), req.ID).SimpleSign("", sp)
					assert.NilError(t, err)
					action, fields := formFields(t, form)
					response = simpleSignPost(t, action, fields)
				} else {
					response = spLogoutResponse(t, sp, req.ID, StatusSuccess, binding)
				}

				var logged strings.Builder
				pt.idp.Logger = log.New(&logged, "", 0)
				pt.idp.AlgorithmPolicy = policy
				w = pt.serveIDP(response)
				assert.Check(t, is.Equal(http.StatusBadRequest, w.Code), name)
				checkRefusedByPolicy(t, logged.String())
			}
		})
	}
	t.Run("SOAP LogoutRequest", func(t *testing.T) {
		for name, policy := range refusingPolicies {
			st := newSOAPLogoutTest(t)
			st.login(t, st.initiator)
			body := soapEnvelopeBytes(t, st.logoutRequest(t, st.initiator, nil))
			var logged strings.Builder
			st.idp.Logger = log.New(&logged, "", 0)
			st.idp.AlgorithmPolicy = policy
			w := st.postSOAP(body)
			checkRefusedByPolicy(t, logged.String())
			assert.Check(t, w.Code != http.StatusOK, name)
		}
	})
}

// checkRefusedByPolicy checks that logged says the policy refused the
// signature of a message, not the IdP's own, which it refuses too.
func checkRefusedByPolicy(t *testing.T, logged string) {
	t.Helper()
	assert.Check(t, is.Contains(logged, "algorithm policy"))
	assert.Check(t, !strings.Contains(logged, "cannot sign"), logged)
}

func TestAlgorithmPolicyEncrypting(t *testing.T) {
	_, cert := rsaTestKey(t)
	methods := []EncryptionMethod{{Algorithm: xmlenc.AES128CBC.Algorithm()}, {Algorithm: xmlenc.AES256CBC.Algorithm()}}
	strict := CNSA1AlgorithmPolicy()
	strict.MinRSAKeySize = 0
	for name, choose := range map[string]func(xmlenc.Encrypter, []EncryptionMethod, *x509.Certificate, *AlgorithmPolicy) xmlenc.Encrypter{
		"assertion": assertionEncrypter, "identifier": identifierEncrypter,
	} {
		// What is chosen, whatever the metadata lists, is what the policy allows.
		for _, methods := range [][]EncryptionMethod{nil, methods} {
			el, err := strict.encrypt(choose(nil, methods, cert, strict), cert, []byte("<x/>"))
			assert.NilError(t, err, name)
			assert.Check(t, is.Equal(encryptionAlgorithm(el), xmlenc.AES256GCM.Algorithm()), name)
			assert.Check(t, is.Equal(encryptionAlgorithm(el.FindElement(".//EncryptedKey")), algorithmRSAOAEP11), name)
		}
	}

	_, err := (&AlgorithmPolicy{MinRSAKeySize: 4096}).encrypt(xmlenc.OAEP(), cert, []byte("<x/>"))
	assert.Check(t, is.ErrorIs(err, ErrUnsupported), "key size")
	_, err = strict.encrypt(xmlenc.OAEP(), cert, []byte("<x/>"))
	assert.Check(t, is.ErrorIs(err, ErrUnsupported), "a configured encrypter is checked")
	allowNothing := &AlgorithmPolicy{BlockCiphers: []string{}}
	_, err = allowNothing.encrypt(assertionEncrypter(nil, nil, cert, allowNothing), cert, []byte("<x/>"))
	assert.Check(t, is.ErrorIs(err, ErrUnsupported))
}

func TestAlgorithmPolicyDecrypting(t *testing.T) {
	key, cert := rsaTestKey(t)
	encrypt := func(encrypter xmlenc.RSA, cipher xmlenc.BlockCipher) *etree.Element {
		encrypter.BlockCipher = cipher
		el, err := encryptIdentifier((&NameID{Value: "alice"}).Element(), cert, encrypter, nil)
		assert.NilError(t, err)
		return el
	}
	gcm := encrypt(xmlenc.OAEP_SHA384(), xmlenc.AES256GCM)
	strict := CNSA1AlgorithmPolicy()
	strict.MinRSAKeySize = 0

	sp := &ServiceProvider{Key: key, Certificate: cert, AlgorithmPolicy: strict}
	_, err := sp.decryptElement(gcm)
	assert.Check(t, err)

	mixed := gcm.Copy()
	mixed.FindElement(".//MGF").CreateAttr("Algorithm", "http://www.w3.org/2009/xmlenc11#mgf1sha1")
	noMGF := gcm.Copy()
	method := noMGF.FindElement(".//EncryptedKey/EncryptionMethod")
	method.RemoveChild(method.SelectElement("MGF"))
	for name, el := range map[string]*etree.Element{
		"cipher":        encrypt(xmlenc.OAEP_SHA384(), xmlenc.AES256CBC),
		"digest":        encrypt(xmlenc.OAEP_SHA256(), xmlenc.AES256GCM),
		"key transport": encrypt(xmlenc.OAEP(), xmlenc.AES256GCM),
		"MGF digest":    mixed,
		"default MGF":   noMGF,
	} {
		_, err := sp.decryptElement(el)
		assert.Check(t, is.ErrorIs(err, ErrUnsupported), name)
	}

	sp.AlgorithmPolicy = &AlgorithmPolicy{MinRSAKeySize: 4096}
	_, err = sp.decryptElement(gcm)
	assert.Check(t, is.ErrorIs(err, ErrUnsupported), "key size")
	// A key that is refused does not keep others from being used.
	sp.AlgorithmPolicy = &AlgorithmPolicy{MinRSAKeySize: 2048}
	sp.DecryptionKeys = append(sp.DecryptionKeys, mustKey(t, 1024))
	_, err = sp.decryptElement(gcm)
	assert.Check(t, err)
}

// The metadata lists only the encryption algorithms that are accepted, and
// the digests of key transport when the policy limits them.
func TestAlgorithmPolicyMetadata(t *testing.T) {
	const mgf = "http://www.w3.org/2009/xmlenc11#mgf1"
	sha1, sha256, sha384, sha512 := xmlenc.SHA1.Algorithm(), xmlenc.SHA256.Algorithm(), xmlenc.SHA384.Algorithm(), xmlenc.SHA512.Algorithm()
	gcm := []EncryptionMethod{{Algorithm: xmlenc.AES256GCM.Algorithm()}, {Algorithm: xmlenc.AES192GCM.Algorithm()}, {Algorithm: xmlenc.AES128GCM.Algorithm()}}
	cnsa := []EncryptionMethod{
		{Algorithm: xmlenc.AES256GCM.Algorithm()},
		{Algorithm: algorithmRSAOAEP11, DigestAlgorithm: sha512, MGFAlgorithm: mgf + "sha512"},
		{Algorithm: algorithmRSAOAEP11, DigestAlgorithm: sha384, MGFAlgorithm: mgf + "sha384"},
	}
	for _, tc := range []struct {
		name   string
		policy *AlgorithmPolicy
		want   []EncryptionMethod
	}{
		{"no policy", nil, append(slices.Clone(gcm), EncryptionMethod{Algorithm: algorithmRSAOAEP11}, EncryptionMethod{Algorithm: algorithmRSAOAEPMGF1P})},
		{"no limit", &AlgorithmPolicy{MinRSAKeySize: 2048}, append(slices.Clone(gcm), EncryptionMethod{Algorithm: algorithmRSAOAEP11}, EncryptionMethod{Algorithm: algorithmRSAOAEPMGF1P})},
		{"key transports", &AlgorithmPolicy{KeyTransports: []string{algorithmRSAOAEP11}}, append(slices.Clone(gcm), EncryptionMethod{Algorithm: algorithmRSAOAEP11})},
		{"CNSA 1.0", CNSA1AlgorithmPolicy(), cnsa},
		{"digests with SHA-1", &AlgorithmPolicy{KeyTransportDigests: []string{sha1, sha256}}, append(slices.Clone(gcm),
			EncryptionMethod{Algorithm: algorithmRSAOAEP11, DigestAlgorithm: sha256, MGFAlgorithm: mgf + "sha256"},
			EncryptionMethod{Algorithm: algorithmRSAOAEPMGF1P, DigestAlgorithm: sha256},
			EncryptionMethod{Algorithm: algorithmRSAOAEPMGF1P, DigestAlgorithm: sha1})},
		{"nothing", &AlgorithmPolicy{BlockCiphers: []string{}, KeyTransportDigests: []string{}}, nil},
	} {
		idpTest := NewIdentityProviderTest(t, applyKey)
		idpTest.SP.RejectCBCEncryption = true
		idpTest.SP.AlgorithmPolicy = tc.policy
		_, methods, err := encryptionKey(idpTest.SP.Metadata().SPSSODescriptors[0].KeyDescriptors)
		assert.NilError(t, err, tc.name)
		assert.Check(t, is.DeepEqual(methods, tc.want), "SP: %s", tc.name)

		idpTest.IDP.AlgorithmPolicy = tc.policy
		_, methods, err = encryptionKey(idpTest.IDP.Metadata().IDPSSODescriptors[0].KeyDescriptors)
		assert.NilError(t, err, tc.name)
		assert.Check(t, is.DeepEqual(methods, tc.want), "IdP: %s", tc.name)
	}
}

// A service provider that follows CNSA 1.0 says so in its metadata, and an
// identity provider with no policy that reads it encrypts with what the
// service provider accepts.
func TestAlgorithmPolicyPeerEncryptsAsPublished(t *testing.T) {
	key, cert := rsaTestKey(t)
	strict := CNSA1AlgorithmPolicy()
	strict.MinRSAKeySize = 0
	sp := NewIdentityProviderTest(t, applyKey).SP
	sp.Key, sp.Certificate, sp.AlgorithmPolicy = key, cert, strict
	buf, err := xml.Marshal(sp.Metadata())
	assert.NilError(t, err)
	var md EntityDescriptor
	assert.NilError(t, xml.Unmarshal(buf, &md))
	recipient, methods, err := encryptionKey(md.SPSSODescriptors[0].KeyDescriptors)
	assert.NilError(t, err)

	for name, choose := range map[string]func(xmlenc.Encrypter, []EncryptionMethod, *x509.Certificate, *AlgorithmPolicy) xmlenc.Encrypter{
		"assertion": assertionEncrypter, "identifier": identifierEncrypter,
	} {
		el, err := (*AlgorithmPolicy)(nil).encrypt(choose(nil, methods, recipient, nil), recipient, []byte("<x/>"))
		assert.NilError(t, err, name)
		keyMethod := el.FindElement(".//EncryptedKey/EncryptionMethod")
		assert.Check(t, is.Equal(keyMethod.SelectAttrValue("Algorithm", ""), algorithmRSAOAEP11), name)
		assert.Check(t, is.Equal(keyMethod.FindElement("./DigestMethod").SelectAttrValue("Algorithm", ""), xmlenc.SHA512.Algorithm()), name)
		encrypted := etree.NewElement("saml:EncryptedAssertion")
		encrypted.AddChild(el)
		plaintext, err := sp.decryptElement(encrypted)
		assert.NilError(t, err, name)
		assert.Check(t, is.Equal(plaintext.Tag, "x"), name)
	}
}

// The metadata lists the algorithms in the order in which this package
// chooses them, from the strongest to the weakest: a peer that takes the
// first it supports (Metadata Profile for Algorithm Support §2.5) chooses as
// this package would.
func TestMetadataOrderIsOrderOfChoice(t *testing.T) {
	isKeyTransport := func(m EncryptionMethod) bool {
		return m.Algorithm == algorithmRSAOAEP11 || m.Algorithm == algorithmRSAOAEPMGF1P
	}
	for name, policy := range map[string]*AlgorithmPolicy{
		"no policy": nil,
		"CNSA 1.0":  CNSA1AlgorithmPolicy(),
		"digests":   {KeyTransportDigests: []string{xmlenc.SHA1.Algorithm(), xmlenc.SHA256.Algorithm(), xmlenc.SHA512.Algorithm()}},
		"ciphers":   {BlockCiphers: []string{xmlenc.AES128CBC.Algorithm(), xmlenc.AES192GCM.Algorithm(), xmlenc.AES128GCM.Algorithm()}},
	} {
		// Each algorithm listed is the one chosen from it and those after it.
		methods := policy.encryptionMethods(true)
		for i, m := range methods {
			var rest []EncryptionMethod
			for _, other := range methods[i:] {
				if isKeyTransport(other) == isKeyTransport(m) {
					rest = append(rest, other)
				}
			}
			chosen := (*AlgorithmPolicy)(nil).chooseEncrypter(rest, nil, xmlenc.AES128CBC)
			if !isKeyTransport(m) {
				assert.Check(t, is.Equal(chosen.BlockCipher.Algorithm(), m.Algorithm), name)
				continue
			}
			assert.Check(t, is.Equal(chosen.Algorithm(), m.Algorithm), name)
			if m.DigestAlgorithm != "" {
				assert.Check(t, is.Equal(chosen.DigestMethod.Algorithm(), m.DigestAlgorithm), name)
			}
		}
	}
}

// What is chosen to encrypt with is what the policy allows and the peer
// lists, and of that what this package prefers.
func TestChooseEncrypter(t *testing.T) {
	const (
		mgf1p, oaep, pkcs1 = algorithmRSAOAEPMGF1P, algorithmRSAOAEP11, algorithmRSA15
		mgf                = "http://www.w3.org/2009/xmlenc11#mgf1"
	)
	sha1, sha256, sha384, sha512 := xmlenc.SHA1.Algorithm(), xmlenc.SHA256.Algorithm(), xmlenc.SHA384.Algorithm(), xmlenc.SHA512.Algorithm()
	gcm256, gcm128, cbc256, cbc128 := xmlenc.AES256GCM.Algorithm(), xmlenc.AES128GCM.Algorithm(), xmlenc.AES256CBC.Algorithm(), xmlenc.AES128CBC.Algorithm()
	m := func(algorithm string) EncryptionMethod { return EncryptionMethod{Algorithm: algorithm} }
	strict := CNSA1AlgorithmPolicy()

	cases := []struct {
		name                         string
		policy                       *AlgorithmPolicy
		methods                      []EncryptionMethod
		keyTransport, digest, cipher string
	}{
		// With no policy, a peer that does not list what is new gets what it
		// got before there were policies.
		{"nothing listed", nil, nil, mgf1p, sha1, cbc128},
		{"an older service provider", nil, []EncryptionMethod{m(cbc128), m(cbc256), m(mgf1p)}, mgf1p, sha1, cbc256},
		{"AES-192 before AES-128", nil, []EncryptionMethod{m(gcm128), m(xmlenc.AES192GCM.Algorithm())}, mgf1p, sha1, xmlenc.AES192GCM.Algorithm()},
		{"only PKCS#1 v1.5 listed", nil, []EncryptionMethod{m(pkcs1)}, mgf1p, sha1, cbc128},
		{"the strongest listed, not the first", nil, []EncryptionMethod{m(cbc128), m(gcm128), m(gcm256), m(mgf1p), m(oaep)}, oaep, sha512, gcm256},
		{"the digest listed", nil, []EncryptionMethod{{Algorithm: oaep, DigestAlgorithm: sha512, MGFAlgorithm: mgf + "sha512"}}, oaep, sha512, cbc128},
		{"the strongest digest listed", nil, []EncryptionMethod{{Algorithm: oaep, DigestAlgorithm: sha256}, {Algorithm: oaep, DigestAlgorithm: sha384}}, oaep, sha384, cbc128},
		{"the other identifier of SHA-384", nil, []EncryptionMethod{{Algorithm: oaep, DigestAlgorithm: algorithmXMLEncSHA384}}, oaep, sha384, cbc128},
		{"a mask generation function with another digest", nil, []EncryptionMethod{{Algorithm: oaep, DigestAlgorithm: sha256, MGFAlgorithm: mgf + "sha1"}, m(mgf1p)}, mgf1p, sha1, cbc128},
		{"an unknown mask generation function", nil, []EncryptionMethod{{Algorithm: oaep, MGFAlgorithm: "urn:x"}}, mgf1p, sha1, cbc128},
		{"mgf1p with a digest", nil, []EncryptionMethod{{Algorithm: mgf1p, DigestAlgorithm: sha256}}, mgf1p, sha256, cbc128},

		{"policy, nothing listed", strict, nil, oaep, sha512, gcm256},
		{"policy and list", strict, []EncryptionMethod{m(gcm128), m(gcm256), {Algorithm: oaep, DigestAlgorithm: sha256}, {Algorithm: oaep, DigestAlgorithm: sha384}}, oaep, sha384, gcm256},
		{"policy, any digest listed", strict, []EncryptionMethod{m(mgf1p), m(oaep)}, oaep, sha512, gcm256},
		{"policy, nothing listed is allowed", strict, []EncryptionMethod{m(cbc128), m(mgf1p), {Algorithm: oaep, DigestAlgorithm: sha256}}, oaep, sha512, gcm256},
		{"policy allows the default", &AlgorithmPolicy{KeyTransportDigests: []string{sha1}, BlockCiphers: []string{cbc128, gcm128}}, nil, mgf1p, sha1, cbc128},
		{"policy allows only SHA-1, peer lists only SHA-2", &AlgorithmPolicy{KeyTransportDigests: []string{sha1}}, []EncryptionMethod{{Algorithm: oaep, DigestAlgorithm: sha256}}, mgf1p, sha1, cbc128},
	}
	for _, tc := range cases {
		encrypter := tc.policy.chooseEncrypter(tc.methods, nil, xmlenc.AES128CBC)
		got := []string{encrypter.Algorithm(), encrypter.DigestMethod.Algorithm(), encrypter.BlockCipher.Algorithm()}
		assert.Check(t, is.DeepEqual(got, []string{tc.keyTransport, tc.digest, tc.cipher}), tc.name)
	}

	// Whatever the peer lists, what is chosen is allowed by the policy.
	_, cert := rsaTestKey(t)
	policies := []*AlgorithmPolicy{
		strict,
		{KeyTransports: []string{mgf1p}},
		{KeyTransports: []string{oaep}, KeyTransportDigests: []string{sha512}},
		{KeyTransportDigests: []string{sha1, sha256}, BlockCiphers: []string{cbc256}},
		{BlockCiphers: []string{xmlenc.AES192GCM.Algorithm()}},
	}
	for i, policy := range policies {
		for _, tc := range cases {
			for _, fallback := range []xmlenc.BlockCipher{xmlenc.AES128CBC, xmlenc.AES256GCM} {
				encrypter := policy.chooseEncrypter(tc.methods, cert, fallback)
				assert.Check(t, policy.CheckKeyTransport(encrypter.Algorithm(), encrypter.DigestMethod.Algorithm()), "policy %d, %s", i, tc.name)
				assert.Check(t, policy.CheckBlockCipher(encrypter.BlockCipher.Algorithm()), "policy %d, %s", i, tc.name)
			}
		}
	}

	// A digest that leaves no room for the content key in the recipient's
	// RSA key is not chosen: SHA-256 is the longest that fits 1024 bits.
	small := &x509.Certificate{PublicKey: &rsa.PublicKey{N: mustKey(t, 1024).N, E: 65537}}
	medium := &x509.Certificate{PublicKey: &rsa.PublicKey{N: mustKey(t, 1280).N, E: 65537}}
	for _, tc := range []struct {
		recipient *x509.Certificate
		methods   []EncryptionMethod
		want      string
	}{
		{small, []EncryptionMethod{m(oaep)}, sha256},
		{medium, []EncryptionMethod{m(oaep)}, sha384},
		{cert, []EncryptionMethod{m(oaep)}, sha512},
		{small, []EncryptionMethod{{Algorithm: oaep, DigestAlgorithm: sha512}, m(mgf1p)}, sha1},
	} {
		encrypter := (*AlgorithmPolicy)(nil).chooseEncrypter(tc.methods, tc.recipient, xmlenc.AES256GCM)
		assert.Check(t, is.Equal(encrypter.DigestMethod.Algorithm(), tc.want))
		if tc.recipient != cert {
			continue
		}
		_, err := (*AlgorithmPolicy)(nil).encrypt(encrypter, cert, []byte("<x/>"))
		assert.Check(t, err)
	}

	// A policy that allows nothing leaves nothing to choose: the default is
	// returned, and refused.
	for _, policy := range []*AlgorithmPolicy{{KeyTransports: []string{}}, {KeyTransportDigests: []string{}}, {BlockCiphers: []string{}}, {KeyTransports: []string{pkcs1}}} {
		_, err := policy.encrypt(policy.chooseEncrypter([]EncryptionMethod{m(gcm256), m(oaep)}, cert, xmlenc.AES128CBC), cert, []byte("<x/>"))
		assert.Check(t, is.ErrorIs(err, ErrUnsupported))
	}
}

func TestEncryptionMethodListsKeyTransport(t *testing.T) {
	const mgf1p, oaep = algorithmRSAOAEPMGF1P, algorithmRSAOAEP11
	sha1, sha256, sha384 := xmlenc.SHA1.Algorithm(), xmlenc.SHA256.Algorithm(), xmlenc.SHA384.Algorithm()
	for _, tc := range []struct {
		method            EncryptionMethod
		algorithm, digest string
		want              bool
	}{
		{EncryptionMethod{Algorithm: oaep}, oaep, sha256, true},
		{EncryptionMethod{Algorithm: oaep}, oaep, sha1, true},
		{EncryptionMethod{Algorithm: oaep}, mgf1p, sha1, false},
		{EncryptionMethod{Algorithm: oaep, DigestAlgorithm: sha384}, oaep, sha384, true},
		{EncryptionMethod{Algorithm: oaep, DigestAlgorithm: algorithmXMLEncSHA384}, oaep, sha384, true},
		{EncryptionMethod{Algorithm: oaep, DigestAlgorithm: sha384}, oaep, sha256, false},
		{EncryptionMethod{Algorithm: oaep, MGFAlgorithm: "http://www.w3.org/2009/xmlenc11#mgf1sha256"}, oaep, sha256, true},
		{EncryptionMethod{Algorithm: oaep, MGFAlgorithm: "http://www.w3.org/2009/xmlenc11#mgf1sha256"}, oaep, sha384, false},
		{EncryptionMethod{Algorithm: oaep, DigestAlgorithm: sha256, MGFAlgorithm: "http://www.w3.org/2009/xmlenc11#mgf1sha1"}, oaep, sha256, false},
		{EncryptionMethod{Algorithm: mgf1p}, mgf1p, sha1, true},
		{EncryptionMethod{Algorithm: mgf1p}, mgf1p, sha256, false},
		{EncryptionMethod{Algorithm: mgf1p, DigestAlgorithm: sha256}, mgf1p, sha256, true},
		{EncryptionMethod{Algorithm: mgf1p, DigestAlgorithm: sha256}, mgf1p, sha1, false},
		{EncryptionMethod{Algorithm: algorithmRSA15}, algorithmRSA15, sha1, false},
		{EncryptionMethod{Algorithm: xmlenc.AES256GCM.Algorithm()}, xmlenc.AES256GCM.Algorithm(), sha256, false},
	} {
		assert.Check(t, is.Equal(tc.method.ListsKeyTransport(tc.algorithm, tc.digest), tc.want), "%+v with %s and %s", tc.method, tc.algorithm, tc.digest)
	}
}
