package saml

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"html"
	"math/big"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/crewjam/saml/internal/xmldsig"
)

var ecdsaEncodingCurves = []struct {
	name   string
	curve  elliptic.Curve
	method string
	size   int // of r||s
}{
	{"p256", elliptic.P256(), dsig.ECDSASHA256SignatureMethod, 64},
	{"p384", elliptic.P384(), dsig.ECDSASHA384SignatureMethod, 96},
	{"p521", elliptic.P521(), dsig.ECDSASHA512SignatureMethod, 132},
}

func ecdsaTestKey(t *testing.T, curve elliptic.Curve) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	assert.NilError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ecdsa"},
		// Other tests replace the package clock.
		NotBefore: time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:  time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	assert.NilError(t, err)
	cert, err := x509.ParseCertificate(der)
	assert.NilError(t, err)
	return key, cert
}

func signatureValue(t *testing.T, signed *etree.Element) []byte {
	t.Helper()
	sig, err := base64.StdEncoding.DecodeString(signed.FindElement("./Signature/SignatureValue").Text())
	assert.NilError(t, err)
	return sig
}

func elementBytes(t *testing.T, el *etree.Element) []byte {
	t.Helper()
	doc := etree.NewDocument()
	doc.SetRoot(el.Copy())
	buf, err := doc.WriteToBytes()
	assert.NilError(t, err)
	return buf
}

// The vectors are made by signxml 5.6.1, an independent implementation of
// XML Signature.
func TestECDSAVerifiesSignxmlSignatures(t *testing.T) {
	for _, tt := range ecdsaEncodingCurves {
		t.Run(tt.name, func(t *testing.T) {
			data, err := os.ReadFile("testdata/signxml_ecdsa_" + tt.name + ".xml")
			assert.NilError(t, err)
			doc := etree.NewDocument()
			assert.NilError(t, doc.ReadFromBytes(data))
			assert.Check(t, is.Len(signatureValue(t, doc.Root()), tt.size))
			certDER, err := base64.StdEncoding.DecodeString(doc.FindElement("//X509Certificate").Text())
			assert.NilError(t, err)
			cert, err := x509.ParseCertificate(certDER)
			assert.NilError(t, err)

			_, err = VerifyMetadataSignature(data, []*x509.Certificate{cert})
			assert.Check(t, err)

			doc.Root().CreateAttr("entityID", "https://evil.example.com/")
			_, err = VerifyMetadataSignature(elementBytes(t, doc.Root()), []*x509.Certificate{cert})
			assert.Check(t, is.ErrorIs(err, ErrInvalidSignature))
		})
	}
}

func TestECDSASignatureEncoding(t *testing.T) {
	for _, tt := range ecdsaEncodingCurves {
		t.Run(tt.name, func(t *testing.T) {
			key, cert := ecdsaTestKey(t, tt.curve)
			metadataURL := url.URL{Scheme: "https", Host: "example.com", Path: "/metadata"}
			for _, encoding := range []ECDSASignatureEncoding{ECDSASignatureDefault, ECDSASignatureDER, ECDSASignatureXMLDSig} {
				der := encoding != ECDSASignatureXMLDSig
				sign := map[string]func() (*etree.Element, error){
					"sp": (&ServiceProvider{Key: key, Certificate: cert, MetadataURL: metadataURL,
						SignatureMethod: tt.method, ECDSASignatureEncoding: encoding}).SignedMetadata,
					"idp signer": (&IdentityProvider{Signer: key, Certificate: cert, MetadataURL: metadataURL,
						SignatureMethod: tt.method, ECDSASignatureEncoding: encoding}).SignedMetadata,
					"idp key": (&IdentityProvider{Key: crypto.PrivateKey(key), Certificate: cert, MetadataURL: metadataURL,
						SignatureMethod: tt.method, ECDSASignatureEncoding: encoding}).SignedMetadata,
				}
				for name, sign := range sign {
					signed, err := sign()
					assert.NilError(t, err, name)
					sig := signatureValue(t, signed)
					if der {
						assert.Check(t, sig[0] == 0x30, "%s: want DER", name)
						_, err = dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{
							Roots: []*x509.Certificate{cert}}).Validate(signed)
						assert.Check(t, err, "%s: goxmldsig, as in earlier versions", name)
					} else {
						assert.Check(t, is.Len(sig, tt.size), name)
					}
					_, err = VerifyMetadataSignature(elementBytes(t, signed), []*x509.Certificate{cert})
					assert.Check(t, err, name)
				}
			}
		})
	}
}

func TestECDSASignatureEncodingFor(t *testing.T) {
	key, cert := ecdsaTestKey(t, elliptic.P256())
	rawSP := &EntityDescriptor{EntityID: "raw"}
	derSP := &EntityDescriptor{EntityID: "der"}
	otherSP := &EntityDescriptor{EntityID: "other"}
	for _, general := range []ECDSASignatureEncoding{ECDSASignatureDefault, ECDSASignatureXMLDSig} {
		idp := &IdentityProvider{Signer: key, Certificate: cert, ECDSASignatureEncoding: general}
		idp.ECDSASignatureEncodingFor = func(sp *EntityDescriptor) ECDSASignatureEncoding {
			switch sp.EntityID { // sp is never nil
			case "raw":
				return ECDSASignatureXMLDSig
			case "der":
				return ECDSASignatureDER
			}
			return ECDSASignatureDefault
		}
		for _, tt := range []struct {
			peer *EntityDescriptor
			raw  bool
		}{
			{rawSP, true},
			{derSP, false},
			{otherSP, general == ECDSASignatureXMLDSig},
			{nil, general == ECDSASignatureXMLDSig},
		} {
			sc, err := (&IdpAuthnRequest{IDP: idp, ServiceProviderMetadata: tt.peer}).signingContext()
			assert.NilError(t, err)
			signed, err := sc.SignEnveloped(etree.NewElement("Response"))
			assert.NilError(t, err)
			assert.Check(t, is.Equal(len(signatureValue(t, signed)) == 64, tt.raw), "%v, general %d", tt.peer, general)
		}

		// A LogoutRequest is encoded for the SP it is sent to.
		write, err := idp.logoutRequestWriter(&LogoutRequest{ID: "id"}, HTTPPostBinding, rawSP)
		assert.NilError(t, err)
		w := httptest.NewRecorder()
		write(w, httptest.NewRequest("GET", "/", nil))
		doc := etree.NewDocument()
		value := regexp.MustCompile(`name="SAMLRequest" value="([^"]*)"`).FindStringSubmatch(w.Body.String())
		assert.Assert(t, is.Len(value, 2))
		message, err := base64.StdEncoding.DecodeString(html.UnescapeString(value[1]))
		assert.NilError(t, err)
		assert.NilError(t, doc.ReadFromBytes(message))
		assert.Check(t, is.Len(signatureValue(t, doc.Root()), 64))
	}

	_, err := (&IdentityProvider{Signer: key, Certificate: cert, ECDSASignatureEncoding: 9}).SignedMetadata()
	assert.Check(t, is.ErrorContains(err, "invalid ECDSA signature encoding 9"))
}

// The service provider verifies what the IdP signs: a signed assertion in a
// signed response, where the inner SignatureValue is covered by the outer
// signature.
func TestECDSANestedSignatures(t *testing.T) {
	key, cert := ecdsaTestKey(t, elliptic.P384())
	sc, err := xmldsig.NewSigningContext(key, [][]byte{cert.Raw}, xmldsig.ECDSARaw)
	assert.NilError(t, err)
	sc.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	assert.NilError(t, sc.SetSignatureMethod(dsig.ECDSASHA384SignatureMethod))

	inner := etree.NewElement("Assertion")
	inner.CreateAttr("ID", "inner")
	inner, err = sc.SignEnveloped(inner)
	assert.NilError(t, err)
	outer := etree.NewElement("Response")
	outer.CreateAttr("ID", "outer")
	outer.AddChild(inner)
	outer, err = sc.SignEnveloped(outer)
	assert.NilError(t, err)
	doc := etree.NewDocument()
	assert.NilError(t, doc.ReadFromBytes(elementBytes(t, outer)))
	outer = doc.Root()

	certStr := base64.StdEncoding.EncodeToString(cert.Raw)
	sp := &ServiceProvider{IDPMetadata: &EntityDescriptor{}, IDPCertificate: &certStr}
	before := string(elementBytes(t, outer))
	signed, err := sp.validatedElement(outer)
	assert.NilError(t, err)
	assert.Check(t, is.Equal(string(elementBytes(t, outer)), before), "the message is not modified")
	_, err = sp.validatedElement(signed.SelectElement("Assertion"))
	assert.Check(t, err)
}

func TestECDSADetachedSignatureEncodings(t *testing.T) {
	for _, tt := range ecdsaEncodingCurves {
		t.Run(tt.name, func(t *testing.T) {
			key, cert := ecdsaTestKey(t, tt.curve)
			certs := []*x509.Certificate{cert}
			sp := &ServiceProvider{Key: key, Certificate: cert, SignatureMethod: tt.method, ECDSASignatureEncoding: ECDSASignatureXMLDSig}
			sc, err := GetSigningContext(sp)
			assert.NilError(t, err)
			encoded, err := signDetached(sc, "SAMLRequest=x")
			assert.NilError(t, err)
			algorithm, sig, err := decodeDetachedSignature(tt.method, encoded, base64.StdEncoding)
			assert.NilError(t, err)
			// OpenSAML makes and accepts only DER here.
			assert.Check(t, cert.CheckSignature(algorithm, []byte("SAMLRequest=x"), sig))

			raw, err := sc.SignString("SAMLRequest=x")
			assert.NilError(t, err)
			assert.Check(t, is.Len(raw, tt.size))
			assert.Check(t, checkDetachedSignature(algorithm, []byte("SAMLRequest=x"), raw, certs, time.Now(), false))
			raw[5] ^= 1
			assert.Check(t, checkDetachedSignature(algorithm, []byte("SAMLRequest=x"), raw, certs, time.Now(), false) != nil)
		})
	}
}
