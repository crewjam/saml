package saml

import (
	"crypto/elliptic"
	"encoding/xml"
	"net/http"
	"net/url"
	"testing"

	dsig "github.com/russellhaering/goxmldsig"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/crewjam/saml/xmlenc"
)

func algorithmExtensions(digests []string, signing ...SigningMethod) *Extensions {
	e := &Extensions{SigningMethods: signing}
	for _, d := range digests {
		e.DigestMethods = append(e.DigestMethods, DigestMethod{Algorithm: d})
	}
	return e
}

func TestDefaultSignatureMethod(t *testing.T) {
	rsaKey := mustKey(t, 2048).Public()
	p256, _ := ecdsaTestKey(t, elliptic.P256())
	p384, _ := ecdsaTestKey(t, elliptic.P384())
	p521, _ := ecdsaTestKey(t, elliptic.P521())
	const (
		rsa1, rsa256, rsa384, rsa512 = dsig.RSASHA1SignatureMethod, dsig.RSASHA256SignatureMethod, dsig.RSASHA384SignatureMethod, dsig.RSASHA512SignatureMethod
		ec256, ec384, ec512          = dsig.ECDSASHA256SignatureMethod, dsig.ECDSASHA384SignatureMethod, dsig.ECDSASHA512SignatureMethod
	)
	sha512 := []string{xmlenc.SHA512.Algorithm()}
	method := func(algorithm string) SigningMethod { return SigningMethod{Algorithm: algorithm} }

	for _, tc := range []struct {
		name      string
		policy    *AlgorithmPolicy
		key       any
		supported []*Extensions
		want      string
	}{
		{"RSA", nil, rsaKey, nil, rsa256},
		{"P-256", nil, p256.Public(), nil, ec256},
		{"P-384", nil, p384.Public(), nil, ec384},
		{"P-521", nil, p521.Public(), nil, ec512},
		{"no algorithms listed", nil, rsaKey, []*Extensions{nil, {}}, rsa256},
		{"the preferred one, not the first listed", nil, rsaKey, []*Extensions{algorithmExtensions(nil, method(ec512), method("urn:x"), method(rsa512), method(rsa256))}, rsa256},
		{"the digest that suits the curve", nil, p384.Public(), []*Extensions{algorithmExtensions(nil, method(ec256), method(ec384), method(ec512))}, ec384},
		{"a longer digest before a shorter one", nil, p384.Public(), []*Extensions{algorithmExtensions(nil, method(ec256), method(ec512))}, ec512},
		{"a shorter digest if it is all that is listed", nil, p521.Public(), []*Extensions{algorithmExtensions(nil, method(ec256), method(ec384))}, ec384},
		{"SHA-1 is not chosen", nil, rsaKey, []*Extensions{algorithmExtensions(nil, method(rsa1), method(rsa384))}, rsa384},
		{"only SHA-1", nil, rsaKey, []*Extensions{algorithmExtensions(nil, method(rsa1))}, rsa256},
		{"key too small for the first", nil, rsaKey, []*Extensions{algorithmExtensions(nil, SigningMethod{Algorithm: rsa512, MinKeySize: 3072}, method(rsa384))}, rsa384},
		{"key too large for the first", nil, rsaKey, []*Extensions{algorithmExtensions(nil, SigningMethod{Algorithm: rsa512, MaxKeySize: 1024}, method(rsa384))}, rsa384},
		{"digest not listed", nil, rsaKey, []*Extensions{algorithmExtensions(sha512, method(rsa256), method(rsa512))}, rsa512},
		{"only digests listed", nil, rsaKey, []*Extensions{algorithmExtensions(sha512)}, rsa512},
		{"role before entity", nil, rsaKey, []*Extensions{algorithmExtensions(nil, method(rsa384)), algorithmExtensions(nil, method(rsa512))}, rsa384},
		{"entity is not combined with role", nil, rsaKey, []*Extensions{algorithmExtensions(sha512, method(ec512)), algorithmExtensions(nil, method(rsa512))}, rsa256},
		{"entity", nil, rsaKey, []*Extensions{nil, algorithmExtensions(nil, method(rsa512))}, rsa512},
		{"not allowed by the policy", &AlgorithmPolicy{SignatureMethods: []string{rsa384}}, rsaKey, []*Extensions{algorithmExtensions(nil, method(rsa512), method(rsa384))}, rsa384},
		{"the policy and the list", &AlgorithmPolicy{SignatureMethods: []string{rsa384, rsa512}}, rsaKey, []*Extensions{algorithmExtensions(nil, method(rsa512), method(rsa256))}, rsa512},
		{"nothing listed is allowed", &AlgorithmPolicy{SignatureMethods: []string{rsa384, rsa512}}, rsaKey, []*Extensions{algorithmExtensions(nil, method(rsa256))}, rsa384},
		{"the policy allows only a shorter digest", &AlgorithmPolicy{SignatureMethods: []string{ec256}}, p384.Public(), nil, ec256},
		{"the policy allows nothing", &AlgorithmPolicy{SignatureMethods: []string{}}, rsaKey, []*Extensions{algorithmExtensions(nil, method(rsa512))}, rsa256},
	} {
		got := tc.policy.DefaultSignatureMethod(tc.key, tc.supported...)
		assert.Check(t, is.Equal(got, tc.want), tc.name)
		// A method that the policy does not allow is chosen only when it
		// allows none, and then nothing is signed with it.
		if err := tc.policy.CheckSigner(tc.key, got); err != nil {
			for _, method := range []string{rsa256, rsa384, rsa512, ec256, ec384, ec512} {
				assert.Check(t, tc.policy.CheckSigner(tc.key, method) != nil, "%s: %s is allowed", tc.name, method)
			}
		}
	}
}

func TestPublishAlgorithms(t *testing.T) {
	key, cert := ecdsaTestKey(t, elliptic.P384())
	sp := &ServiceProvider{Key: key, Certificate: cert}
	assert.Check(t, sp.Metadata().SPSSODescriptors[0].Extensions == nil)

	idp := &IdentityProvider{Signer: key, Certificate: cert, PublishAlgorithms: true, AlgorithmPolicy: CNSA1AlgorithmPolicy(),
		SSOURL:         url.URL{Scheme: "https", Host: "idp.example.com", Path: "/sso"},
		MetadataScopes: []ShibbolethScope{{Value: "example.com"}}}
	buf, err := xml.Marshal(idp.Metadata())
	assert.NilError(t, err)
	var md EntityDescriptor
	assert.NilError(t, xml.Unmarshal(buf, &md))
	ext := md.IDPSSODescriptors[0].Extensions
	assert.Check(t, is.Len(ext.ShibbolethScopes, 1))
	digests := make([]string, 0, len(ext.DigestMethods))
	for _, d := range ext.DigestMethods {
		digests = append(digests, d.Algorithm)
	}
	assert.Check(t, is.DeepEqual(digests, []string{xmlenc.SHA384.Algorithm(), xmlenc.SHA512.Algorithm()}))
	for i := range ext.SigningMethods {
		ext.SigningMethods[i].XMLName = xml.Name{}
	}
	assert.Check(t, is.DeepEqual(ext.SigningMethods, []SigningMethod{
		{Algorithm: dsig.RSASHA384SignatureMethod, MinKeySize: 3072},
		{Algorithm: dsig.RSASHA512SignatureMethod, MinKeySize: 3072},
		{Algorithm: dsig.ECDSASHA384SignatureMethod, MinKeySize: 384, MaxKeySize: 384},
		{Algorithm: dsig.ECDSASHA512SignatureMethod, MinKeySize: 384, MaxKeySize: 384},
	}))

	// The SP that reads it signs as the IdP asks.
	sp = &ServiceProvider{Key: mustKey(t, 3072), IDPMetadata: &md}
	assert.Check(t, is.Equal(sp.DefaultSignatureMethod(), dsig.RSASHA384SignatureMethod))
}

// The IdP signs a Response with an algorithm the SP's metadata lists.
func TestIDPConsultsServiceProviderAlgorithms(t *testing.T) {
	test := newSignedAuthnRequestTest(t)
	u, err := test.SP.MakeRedirectAuthenticationRequest("relay")
	assert.NilError(t, err)
	r, err := http.NewRequest(http.MethodGet, u.String(), nil)
	assert.NilError(t, err)
	req, err := validateAuthnRequest(t, test, r)
	assert.NilError(t, err)
	test.IDP.SignatureMethod = ""
	req.ServiceProviderMetadata.SPSSODescriptors[0].Extensions = algorithmExtensions(nil, SigningMethod{Algorithm: dsig.RSASHA512SignatureMethod})
	sc, err := req.signingContext()
	assert.NilError(t, err)
	assert.Check(t, is.Equal(sc.GetSignatureMethodIdentifier(), dsig.RSASHA512SignatureMethod))
	test.IDP.SignatureMethod = dsig.RSASHA256SignatureMethod
	sc, err = req.signingContext()
	assert.NilError(t, err)
	assert.Check(t, is.Equal(sc.GetSignatureMethodIdentifier(), dsig.RSASHA256SignatureMethod), "a configured method is used")
}
