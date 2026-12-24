package saml

import (
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"log"
	"math/big"
	"net/http"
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
	for name, choose := range map[string]func(xmlenc.Encrypter, []EncryptionMethod, *AlgorithmPolicy) (xmlenc.Encrypter, error){
		"assertion": assertionEncrypter, "identifier": identifierEncrypter,
	} {
		// What is chosen, whatever the metadata lists, is what the policy
		// allows. If the metadata lists block ciphers, but none that the
		// policy allows, nothing is chosen: the recipient may be sent others
		// only if it lists none (Metadata Profile for Algorithm Support §2.5).
		_, err := choose(nil, methods, strict)
		assert.Check(t, is.ErrorIs(err, ErrUnsupported), name)
		for _, methods := range [][]EncryptionMethod{nil, append(methods, EncryptionMethod{Algorithm: xmlenc.AES256GCM.Algorithm()})} {
			encrypter, err := choose(nil, methods, strict)
			assert.NilError(t, err, name)
			el, err := strict.encrypt(encrypter, cert, []byte("<x/>"))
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
	encrypter, err := assertionEncrypter(nil, nil, allowNothing)
	assert.NilError(t, err)
	_, err = allowNothing.encrypt(encrypter, cert, []byte("<x/>"))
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

// The metadata lists only the encryption algorithms that are accepted.
func TestAlgorithmPolicyMetadata(t *testing.T) {
	sp := NewIdentityProviderTest(t, applyKey).SP
	sp.AlgorithmPolicy = CNSA1AlgorithmPolicy()
	_, methods, err := encryptionKey(sp.Metadata().SPSSODescriptors[0].KeyDescriptors)
	assert.NilError(t, err)
	assert.Check(t, is.DeepEqual(methods, []EncryptionMethod{
		{Algorithm: xmlenc.AES256GCM.Algorithm()},
		{Algorithm: algorithmRSAOAEP11, DigestMethod: xmlenc.SHA384.Algorithm(), MGF: mgfSHA384},
		{Algorithm: algorithmRSAOAEP11, DigestMethod: xmlenc.SHA512.Algorithm(), MGF: mgfSHA512},
	}))
}
