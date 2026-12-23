//go:build go1.27

package saml

import (
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/xml"
	"math/big"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

var allowMLDSA = &AlgorithmPolicy{AllowExperimentalMLDSA: true}

func mldsaTestKey(t *testing.T, params mldsa.Parameters) (*mldsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := mldsa.GenerateKey(params)
	assert.NilError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ml-dsa"},
		NotBefore:    time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	assert.NilError(t, err)
	cert, err := x509.ParseCertificate(der)
	assert.NilError(t, err)
	return key, cert
}

// The vectors are made with lxml and with Python's cryptography package, not
// with this package or Go.
func TestMLDSAVerifiesVectors(t *testing.T) {
	for _, name := range []string{"44", "65", "87"} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile("testdata/mldsa_" + name + ".xml") //nolint:gosec // a test file
			assert.NilError(t, err)
			doc := etree.NewDocument()
			assert.NilError(t, doc.ReadFromBytes(data))
			certDER, err := base64.StdEncoding.DecodeString(doc.FindElement("//X509Certificate").Text())
			assert.NilError(t, err)
			cert, err := x509.ParseCertificate(certDER)
			assert.NilError(t, err)
			certs := []*x509.Certificate{cert}

			_, err = VerifyMetadataSignatureWithPolicy(data, certs, allowMLDSA)
			assert.NilError(t, err)
			_, other := mldsaTestKey(t, cert.PublicKey.(*mldsa.PublicKey).Parameters())
			_, err = VerifyMetadataSignatureWithPolicy(data, []*x509.Certificate{other}, allowMLDSA)
			assert.Check(t, is.ErrorIs(err, ErrInvalidSignature), "another certificate")

			// It is refused unless enabled.
			_, err = VerifyMetadataSignature(data, certs)
			assert.Check(t, is.ErrorIs(err, ErrUnsupported))
			_, err = VerifyMetadataSignatureWithPolicy(data, certs, &AlgorithmPolicy{})
			assert.Check(t, is.ErrorIs(err, ErrUnsupported))
			_, err = VerifyMetadataSignatureWithPolicy(data, certs, &AlgorithmPolicy{
				AllowExperimentalMLDSA: true, SignatureMethods: []string{dsig.RSASHA256SignatureMethod}})
			assert.Check(t, is.ErrorIs(err, ErrUnsupported))

			for name, tamper := range map[string]func(root *etree.Element){
				"content":       func(root *etree.Element) { root.CreateAttr("entityID", "https://evil.example.com/") },
				"added element": func(root *etree.Element) { root.CreateElement("md:Extensions") },
				"digest value":  func(root *etree.Element) { root.FindElement("//DigestValue").SetText("AAAA") },
				"no transforms": func(root *etree.Element) {
					ref := root.FindElement("//Reference")
					ref.RemoveChild(ref.SelectElement("Transforms"))
				},
				"reference":    func(root *etree.Element) { root.FindElement("//Reference").CreateAttr("URI", "") },
				"empty value":  func(root *etree.Element) { root.FindElement("//SignatureValue").SetText("") },
				"wrong value":  func(root *etree.Element) { root.FindElement("//SignatureValue").SetText("AAAA") },
				"second value": func(root *etree.Element) { root.FindElement("//Signature").CreateElement("SignatureValue") },
				"no signed info": func(root *etree.Element) {
					s := root.FindElement("//Signature")
					s.RemoveChild(s.SelectElement("SignedInfo"))
				},
				"context": func(root *etree.Element) {
					method := root.FindElement("//SignatureMethod")
					method.Child = nil
					context := method.CreateElement("SignatureContext")
					context.CreateAttr("xmlns", "http://www.w3.org/2026/08/xmldsig-more#")
					context.SetText("AAAA")
				},
				"unknown parameter": func(root *etree.Element) { root.FindElement("//SignatureMethod").CreateElement("X") },
				"other size": func(root *etree.Element) {
					method := root.FindElement("//SignatureMethod")
					if method.SelectAttrValue("Algorithm", "") == MLDSA44SignatureMethod {
						method.CreateAttr("Algorithm", MLDSA65SignatureMethod)
					} else {
						method.CreateAttr("Algorithm", MLDSA44SignatureMethod)
					}
				},
				"second signature": func(root *etree.Element) { root.AddChild(root.FindElement("//Signature").Copy()) },
			} {
				doc := etree.NewDocument()
				assert.NilError(t, doc.ReadFromBytes(data))
				tamper(doc.Root())
				_, err := VerifyMetadataSignatureWithPolicy(elementBytes(t, doc.Root()), certs, allowMLDSA)
				assert.Check(t, err != nil, name)
			}
		})
	}
}

// A valid signature with a context string was made for something else.
func TestMLDSARefusesContext(t *testing.T) {
	data, err := os.ReadFile("testdata/mldsa_65_context.xml")
	assert.NilError(t, err)
	doc := etree.NewDocument()
	assert.NilError(t, doc.ReadFromBytes(data))
	certDER, err := base64.StdEncoding.DecodeString(doc.FindElement("//X509Certificate").Text())
	assert.NilError(t, err)
	cert, err := x509.ParseCertificate(certDER)
	assert.NilError(t, err)
	_, err = VerifyMetadataSignatureWithPolicy(data, []*x509.Certificate{cert}, allowMLDSA)
	assert.Check(t, is.ErrorIs(err, ErrInvalidSignature))
	assert.Check(t, is.ErrorContains(err, "SignatureContext"))
}

// A signed element moved elsewhere in the message must not vouch for its new
// surroundings.
func TestMLDSASignatureWrapping(t *testing.T) {
	key, cert := mldsaTestKey(t, mldsa.MLDSA44())
	sp := &ServiceProvider{Key: key, SignatureMethod: MLDSA44SignatureMethod, Certificate: cert, AlgorithmPolicy: allowMLDSA}
	signed, err := sp.SignedMetadata()
	assert.NilError(t, err)
	sigEl := signed.SelectElement("Signature").Copy()

	evil := etree.NewElement("md:EntityDescriptor")
	evil.CreateAttr("xmlns:md", "urn:oasis:names:tc:SAML:2.0:metadata")
	evil.CreateAttr("ID", "evil")
	evil.CreateAttr("entityID", "https://evil.example.com/")
	evil.AddChild(sigEl)
	evil.CreateElement("md:Extensions").AddChild(signed)
	for _, id := range []string{"evil", signed.SelectAttrValue("ID", "")} {
		evil.CreateAttr("ID", id)
		_, err = VerifyMetadataSignatureWithPolicy(elementBytes(t, evil), []*x509.Certificate{cert}, allowMLDSA)
		assert.Check(t, is.ErrorIs(err, ErrInvalidSignature), id)
	}
}

func TestMLDSASigning(t *testing.T) {
	for _, tt := range []struct {
		params mldsa.Parameters
		method string
		digest string
	}{
		{mldsa.MLDSA44(), MLDSA44SignatureMethod, "http://www.w3.org/2001/04/xmlenc#sha256"},
		{mldsa.MLDSA65(), MLDSA65SignatureMethod, "http://www.w3.org/2001/04/xmldsig-more#sha384"},
		{mldsa.MLDSA87(), MLDSA87SignatureMethod, "http://www.w3.org/2001/04/xmlenc#sha512"},
	} {
		key, cert := mldsaTestKey(t, tt.params)
		sp := &ServiceProvider{Key: key, Certificate: cert, AlgorithmPolicy: allowMLDSA}
		idp := &IdentityProvider{Signer: key, Certificate: cert, AlgorithmPolicy: allowMLDSA}
		assert.Check(t, is.Equal(sp.DefaultSignatureMethod(), tt.method))
		for _, sign := range []func() (*etree.Element, error){sp.SignedMetadata, idp.SignedMetadata} {
			signed, err := sign()
			assert.NilError(t, err)
			assert.Check(t, is.Equal(signed.FindElement("./Signature/SignedInfo/SignatureMethod").SelectAttrValue("Algorithm", ""), tt.method))
			assert.Check(t, is.Equal(signed.FindElement(".//DigestMethod").SelectAttrValue("Algorithm", ""), tt.digest))
			assert.Check(t, is.Len(signatureValue(t, signed), tt.params.SignatureSize()))
			_, err = VerifyMetadataSignatureWithPolicy(elementBytes(t, signed), []*x509.Certificate{cert}, allowMLDSA)
			assert.Check(t, err)
		}

		// It is refused unless enabled, or with another key.
		sp.AlgorithmPolicy, idp.AlgorithmPolicy = nil, nil
		_, err := sp.SignedMetadata()
		assert.Check(t, is.ErrorIs(err, ErrUnsupported))
		_, err = idp.SignedMetadata()
		assert.Check(t, is.ErrorIs(err, ErrUnsupported))
	}

	key, cert := mldsaTestKey(t, mldsa.MLDSA44())
	_, err := (&ServiceProvider{Key: key, Certificate: cert, SignatureMethod: MLDSA87SignatureMethod, AlgorithmPolicy: allowMLDSA}).SignedMetadata()
	assert.Check(t, is.ErrorContains(err, "cannot be used"))
	ecKey, ecCert := ecdsaTestKey(t, elliptic.P256())
	_, err = (&ServiceProvider{Key: ecKey, Certificate: ecCert, SignatureMethod: MLDSA87SignatureMethod, AlgorithmPolicy: allowMLDSA}).SignedMetadata()
	assert.Check(t, is.ErrorContains(err, "ML-DSA key"))
	_, err = GetSigningContext(&ServiceProvider{Key: key, Certificate: cert, SignatureMethod: MLDSA44SignatureMethod, AlgorithmPolicy: allowMLDSA})
	assert.Check(t, is.ErrorIs(err, ErrUnsupported))
}

func TestMLDSADetachedSignature(t *testing.T) {
	key, cert := mldsaTestKey(t, mldsa.MLDSA65())
	signer := &ServiceProvider{Key: key, Certificate: cert, AlgorithmPolicy: allowMLDSA}
	u, err := signer.RedirectBindingURL("https://sp.example.com/slo", "SAMLResponse", etree.NewElement("x"), "relay", MLDSA65SignatureMethod)
	assert.NilError(t, err)
	message := func(t *testing.T, u *url.URL) *redirectBindingMessage {
		t.Helper()
		m, err := parseRedirectBindingQuery(u.RawQuery, "SAMLResponse")
		assert.NilError(t, err)
		return m
	}

	certStr := base64.StdEncoding.EncodeToString(cert.Raw)
	sp := &ServiceProvider{IDPMetadata: &EntityDescriptor{}, IDPCertificate: &certStr, AlgorithmPolicy: allowMLDSA}
	assert.Check(t, sp.verifyRedirectBindingSignature(message(t, u)))
	sp.AlgorithmPolicy = nil
	assert.Check(t, is.ErrorIs(sp.verifyRedirectBindingSignature(message(t, u)), ErrUnsupported))
	sp.AlgorithmPolicy = allowMLDSA
	q := u.Query()
	q.Set("RelayState", "other")
	u.RawQuery = q.Encode()
	assert.Check(t, sp.verifyRedirectBindingSignature(message(t, u)) != nil)
}

func TestMLDSAMetadata(t *testing.T) {
	key, cert := mldsaTestKey(t, mldsa.MLDSA87())
	idp := &IdentityProvider{Signer: key, Certificate: cert, AlgorithmPolicy: allowMLDSA, PublishAlgorithms: true}
	descriptor := idp.Metadata().IDPSSODescriptors[0]
	assert.Assert(t, is.Len(descriptor.KeyDescriptors, 1))
	assert.Check(t, is.Equal(descriptor.KeyDescriptors[0].Use, "signing"), "nothing can be encrypted to an ML-DSA key")
	buf, err := xml.Marshal(descriptor.Extensions)
	assert.NilError(t, err)
	assert.Check(t, is.Contains(string(buf), MLDSA87SignatureMethod))
	idp.AlgorithmPolicy = nil
	buf, err = xml.Marshal(idp.Metadata().IDPSSODescriptors[0].Extensions)
	assert.NilError(t, err)
	assert.Check(t, !is.Contains(string(buf), MLDSA87SignatureMethod)().Success())
}

// The logout state is authenticated by LogoutStateKey.
func TestMLDSALogoutState(t *testing.T) {
	key, cert := mldsaTestKey(t, mldsa.MLDSA87())
	idp := &IdentityProvider{Signer: key, Certificate: cert, AlgorithmPolicy: allowMLDSA}
	state := &logoutState{Expires: TimeNow().Add(time.Hour)}
	_, err := idp.encodeLogoutState(state)
	assert.Check(t, is.ErrorIs(err, errLogoutStateKeyRequired))

	idp.LogoutStateKey = make([]byte, 32)
	value, err := idp.encodeLogoutState(state)
	assert.NilError(t, err)
	_, err = idp.decodeLogoutState(value)
	assert.Check(t, err)
	assert.Check(t, len(value) < 4000)

	// One that is not encrypted is refused: nothing authenticates it.
	rsaKey, rsaCert := rsaTestKey(t)
	unencrypted, err := (&IdentityProvider{Signer: rsaKey, Certificate: rsaCert}).encodeLogoutState(state)
	assert.NilError(t, err)
	_, err = idp.decodeLogoutState(unencrypted)
	assert.Check(t, is.ErrorIs(err, errLogoutStateKeyRequired))
	tampered := []byte(value)
	tampered[len(tampered)/2] ^= 1
	_, err = idp.decodeLogoutState(string(tampered))
	assert.Check(t, err != nil)
}
