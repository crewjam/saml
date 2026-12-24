package saml

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/xml"
	"math/big"
	"testing"
	"time"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/crewjam/saml/xmlenc"
)

const (
	mgfSHA1   = "http://www.w3.org/2009/xmlenc11#mgf1sha1"
	mgfSHA256 = "http://www.w3.org/2009/xmlenc11#mgf1sha256"
	mgfSHA384 = "http://www.w3.org/2009/xmlenc11#mgf1sha384"
	mgfSHA512 = "http://www.w3.org/2009/xmlenc11#mgf1sha512"
)

// The digest and mask generation function of an EncryptionMethod are read
// from the right namespaces, and written in the order of the schema.
func TestEncryptionMethodParameters(t *testing.T) {
	const in = `<KeyDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:e="http://www.w3.org/2001/04/xmlenc#" xmlns:e11="http://www.w3.org/2009/xmlenc11#" xmlns:x="urn:x">` +
		`<ds:KeyInfo/>` +
		`<EncryptionMethod Algorithm="a"><e:KeySize>256</e:KeySize><ds:DigestMethod Algorithm="d" x:Algorithm="wrong"/><e11:MGF Algorithm="m"/></EncryptionMethod>` +
		`<EncryptionMethod Algorithm="b"><x:DigestMethod Algorithm="wrong"/><x:MGF Algorithm="wrong"/></EncryptionMethod>` +
		`<EncryptionMethod Algorithm="c"><ds:DigestMethod/><e11:MGF/></EncryptionMethod>` +
		`</KeyDescriptor>`
	size := 256
	want := []EncryptionMethod{{Algorithm: "a", KeySize: &size, DigestMethod: "d", MGF: "m"}, {Algorithm: "b"}, {Algorithm: "c"}}
	var kd KeyDescriptor
	assert.NilError(t, xml.Unmarshal([]byte(in), &kd))
	assert.Check(t, is.DeepEqual(kd.EncryptionMethods, want))

	out, err := xml.Marshal(kd)
	assert.NilError(t, err)
	assert.Check(t, is.Contains(string(out), `<EncryptionMethod Algorithm="a"><KeySize xmlns="http://www.w3.org/2001/04/xmlenc#">256</KeySize>`+
		`<DigestMethod xmlns="http://www.w3.org/2000/09/xmldsig#" Algorithm="d"></DigestMethod><MGF xmlns="http://www.w3.org/2009/xmlenc11#" Algorithm="m"></MGF></EncryptionMethod>`+
		`<EncryptionMethod Algorithm="b"></EncryptionMethod>`))
	var again KeyDescriptor
	assert.NilError(t, xml.Unmarshal(out, &again))
	assert.Check(t, is.DeepEqual(again.EncryptionMethods, want))
}

func TestDefaultEncrypterKeyTransport(t *testing.T) {
	sha1, sha256, sha384, sha512 := xmlenc.SHA1.Algorithm(), xmlenc.SHA256.Algorithm(), xmlenc.SHA384.Algorithm(), xmlenc.SHA512.Algorithm()
	oaep := func(digest, mgf string) EncryptionMethod {
		return EncryptionMethod{Algorithm: algorithmRSAOAEP11, DigestMethod: digest, MGF: mgf}
	}
	mgf1p := func(digest, mgf string) EncryptionMethod {
		return EncryptionMethod{Algorithm: algorithmRSAOAEPMGF1P, DigestMethod: digest, MGF: mgf}
	}
	digests := func(digests ...string) *AlgorithmPolicy { return &AlgorithmPolicy{KeyTransportDigests: digests} }
	const old, new11 = algorithmRSAOAEPMGF1P, algorithmRSAOAEP11
	for _, tc := range []struct {
		name              string
		methods           []EncryptionMethod
		policy            *AlgorithmPolicy
		algorithm, digest string
	}{
		{"none listed", nil, nil, old, sha1},
		{"only a block cipher listed", []EncryptionMethod{{Algorithm: xmlenc.AES256GCM.Algorithm()}}, nil, old, sha1},
		{"mgf1p", []EncryptionMethod{mgf1p("", "")}, nil, old, sha1},
		{"mgf1p after rsa-oaep", []EncryptionMethod{oaep("", ""), mgf1p("", "")}, nil, old, sha1},
		{"mgf1p with a digest", []EncryptionMethod{mgf1p(sha256, "")}, nil, old, sha256},
		{"mgf1p with its only MGF", []EncryptionMethod{mgf1p(sha512, mgfSHA1)}, nil, old, sha512},
		{"mgf1p with another MGF", []EncryptionMethod{mgf1p("", mgfSHA256), oaep("", "")}, nil, new11, sha256},
		{"rsa-oaep", []EncryptionMethod{oaep("", "")}, nil, new11, sha256},
		{"rsa-oaep with a digest", []EncryptionMethod{oaep(sha384, "")}, nil, new11, sha384},
		{"rsa-oaep with an MGF", []EncryptionMethod{oaep("", mgfSHA512)}, nil, new11, sha512},
		{"rsa-oaep with both", []EncryptionMethod{oaep(sha384, mgfSHA384)}, nil, new11, sha384},
		{"rsa-oaep with SHA-1", []EncryptionMethod{oaep(sha1, mgfSHA1)}, nil, new11, sha1},
		{"the first listed", []EncryptionMethod{oaep(sha512, mgfSHA512), oaep(sha256, mgfSHA256)}, nil, new11, sha512},
		{"different digests are skipped", []EncryptionMethod{oaep(sha256, mgfSHA1), oaep(sha384, "")}, nil, new11, sha384},
		{"unknown digests are skipped", []EncryptionMethod{oaep("urn:x", ""), oaep("", "urn:x"), oaep(sha512, "")}, nil, new11, sha512},
		{"nothing usable is listed", []EncryptionMethod{{Algorithm: algorithmRSA15}, oaep("urn:x", "")}, nil, old, sha1},

		{"the policy limits rsa-oaep", []EncryptionMethod{mgf1p("", ""), oaep("", "")}, digests(sha512, sha384), new11, sha384},
		{"the policy skips the first", []EncryptionMethod{oaep(sha256, mgfSHA256), oaep(sha512, mgfSHA512)}, digests(sha384, sha512), new11, sha512},
		{"the policy skips MGF1 with SHA-1", []EncryptionMethod{mgf1p(sha256, ""), oaep(sha256, "")}, digests(sha256), new11, sha256},
		{"the policy limits key transports", []EncryptionMethod{mgf1p("", ""), oaep("", "")}, &AlgorithmPolicy{KeyTransports: []string{new11}}, new11, sha256},
		// Metadata never overrides the policy, even if nothing is left.
		{"only what the policy refuses", []EncryptionMethod{mgf1p("", ""), oaep(sha256, mgfSHA256)}, digests(sha384), new11, sha384},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for name, choose := range map[string]func(xmlenc.Encrypter, []EncryptionMethod, *AlgorithmPolicy) xmlenc.Encrypter{
				"assertion": assertionEncrypter, "identifier": identifierEncrypter,
			} {
				enc, ok := choose(nil, tc.methods, tc.policy).(xmlenc.RSA)
				assert.Assert(t, ok)
				assert.Check(t, is.Equal(enc.Algorithm(), tc.algorithm), name)
				assert.Check(t, is.Equal(enc.DigestMethod.Algorithm(), tc.digest), name)
				assert.Check(t, tc.policy.CheckKeyTransport(enc.Algorithm(), enc.DigestMethod.Algorithm()), name)
			}
		})
	}
}

// The metadata states which digests the policy allows, unless it allows all.
func TestAlgorithmPolicyPublishesKeyTransportDigests(t *testing.T) {
	list := func(p *AlgorithmPolicy) []EncryptionMethod {
		return p.encryptionMethods([]EncryptionMethod{{Algorithm: algorithmRSAOAEPMGF1P}, {Algorithm: algorithmRSAOAEP11}})
	}
	both := []EncryptionMethod{{Algorithm: algorithmRSAOAEPMGF1P}, {Algorithm: algorithmRSAOAEP11}}
	assert.Check(t, is.DeepEqual(list(nil), both))
	assert.Check(t, is.DeepEqual(list(&AlgorithmPolicy{}), both))
	assert.Check(t, is.DeepEqual(list(&AlgorithmPolicy{KeyTransportDigests: []string{xmlenc.SHA1.Algorithm(), xmlenc.SHA512.Algorithm()}}), []EncryptionMethod{
		{Algorithm: algorithmRSAOAEPMGF1P},
		{Algorithm: algorithmRSAOAEP11, DigestMethod: xmlenc.SHA512.Algorithm(), MGF: mgfSHA512},
		{Algorithm: algorithmRSAOAEP11, DigestMethod: xmlenc.SHA1.Algorithm(), MGF: mgfSHA1},
	}))
	assert.Check(t, is.Len(list(&AlgorithmPolicy{KeyTransportDigests: []string{}}), 0))
}

// A service provider chooses from the IdP's metadata in the same way.
func TestIDPEncryptionRecipientKeyTransport(t *testing.T) {
	_, cert := rsaTestKey(t)
	sp := &ServiceProvider{IDPMetadata: &EntityDescriptor{IDPSSODescriptors: []IDPSSODescriptor{{}}}}
	sp.IDPMetadata.IDPSSODescriptors[0].KeyDescriptors = []KeyDescriptor{{
		Use:               "encryption",
		KeyInfo:           KeyInfo{X509Data: X509Data{X509Certificates: []X509Certificate{{Data: base64.StdEncoding.EncodeToString(cert.Raw)}}}},
		EncryptionMethods: []EncryptionMethod{{Algorithm: algorithmRSAOAEP11, DigestMethod: xmlenc.SHA384.Algorithm()}},
	}}
	chosen, _, err := sp.idpEncryptionRecipient()
	assert.NilError(t, err)
	enc, ok := chosen.(xmlenc.RSA)
	assert.Assert(t, ok)
	assert.Check(t, is.Equal(enc.Algorithm(), algorithmRSAOAEP11))
	assert.Check(t, is.Equal(enc.DigestMethod.Algorithm(), xmlenc.SHA384.Algorithm()))
}

// largeKey returns an RSA key that CNSA1AlgorithmPolicy allows, and its
// certificate.
func largeKey(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	assert.NilError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "large"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	assert.NilError(t, err)
	cert, err := x509.ParseCertificate(der)
	assert.NilError(t, err)
	return key, cert
}

// An IdP with no settings can log a user in at an SP that follows CNSA 1.0,
// from what the SP's metadata lists, after it is written and read. The SP
// can have other keys, whose EncryptionMethods do not matter.
func TestLoginAtCNSA1ServiceProvider(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	idpKey, idpCert := largeKey(t)
	test.IDP.Key, test.IDP.Certificate = idpKey, idpCert
	test.SP.Key, test.SP.Certificate = largeKey(t)
	test.SP.AlgorithmPolicy = CNSA1AlgorithmPolicy()
	test.SP.PublishAlgorithms = true
	test.SP.IDPMetadata = test.IDP.Metadata()

	buf, err := xml.Marshal(test.SP.Metadata())
	assert.NilError(t, err)
	var metadata EntityDescriptor
	assert.NilError(t, xml.Unmarshal(buf, &metadata))
	role := &metadata.SPSSODescriptors[0]
	other := KeyDescriptor{
		KeyInfo:           KeyInfo{X509Data: X509Data{X509Certificates: []X509Certificate{{Data: base64.StdEncoding.EncodeToString(idpCert.Raw)}}}},
		EncryptionMethods: []EncryptionMethod{{Algorithm: algorithmRSAOAEPMGF1P}, {Algorithm: xmlenc.AES128CBC.Algorithm()}},
	}
	next := other
	next.Use = "encryption"
	role.KeyDescriptors = append(append([]KeyDescriptor{other}, role.KeyDescriptors...), next)

	authReq, err := test.SP.MakeAuthenticationRequest(test.IDP.SSOURL.String(), HTTPPostBinding, HTTPPostBinding)
	assert.NilError(t, err)
	req, err := NewIdpAuthnRequest(&test.IDP, postForm(t, authReq.Post("")))
	assert.NilError(t, err)
	assert.NilError(t, req.Validate())
	req.ServiceProviderMetadata, req.SPSSODescriptor = &metadata, role
	assert.NilError(t, DefaultAssertionMaker{}.MakeAssertion(req, &Session{ID: "s", NameID: "alice", UserName: "alice"}))
	form, err := req.PostBinding()
	assert.NilError(t, err)
	response, err := base64.StdEncoding.DecodeString(form.SAMLResponse)
	assert.NilError(t, err)
	assertion, err := test.SP.ParseXMLResponse(response, []string{authReq.ID}, test.SP.AcsURL)
	assert.NilError(t, err)
	assert.Check(t, is.Equal(assertion.Subject.NameID.Value, "alice"))

	method := req.AssertionEl.FindElement(".//EncryptedKey/EncryptionMethod")
	assert.Assert(t, method != nil, "the assertion is encrypted")
	assert.Check(t, is.Equal(method.SelectAttrValue("Algorithm", ""), algorithmRSAOAEP11))
	assert.Check(t, is.Equal(method.FindElement("./DigestMethod").SelectAttrValue("Algorithm", ""), xmlenc.SHA384.Algorithm()))
	assert.Check(t, is.Equal(method.FindElement("./MGF").SelectAttrValue("Algorithm", ""), mgfSHA384))
}
