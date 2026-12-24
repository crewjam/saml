package samlidp_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/x/samlidp"
	"github.com/crewjam/saml/x/samlsp"
	"github.com/crewjam/saml/xmlenc"
)

// Two parties that both follow CNSA 1.0 can log a user in, with signed
// requests and an encrypted assertion, and no setting but the policy.
func TestCNSA1Login(t *testing.T) {
	signKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signCert, err := selfSigned("sign", signKey)
	if err != nil {
		t.Fatal(err)
	}
	encKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	encCert, err := selfSigned("encrypt", encKey)
	if err != nil {
		t.Fatal(err)
	}
	policy := saml.CNSA1AlgorithmPolicy()
	p := newPair(t,
		[]samlidp.Option{samlidp.WithSigningKey(signKey, signCert), samlidp.WithAlgorithmPolicy(policy)},
		[]samlsp.Option{samlsp.WithSigningKey(signKey, signCert), samlsp.WithEncryptionKey(encKey, encCert),
			samlsp.SignAuthnRequests, samlsp.WithAlgorithmPolicy(policy)})
	if a, _ := p.login(t, nil, testSubject); a.NameID.Value != testSubject.NameID {
		t.Errorf("NameID = %q", a.NameID)
	}

	_, root, _, err := p.tryRespond(t, testSubject)
	if err != nil {
		t.Fatal(err)
	}
	data := root.FindElement("./EncryptedAssertion/EncryptedData")
	if data == nil {
		t.Fatal("the assertion is not encrypted")
	}
	if got := data.FindElement("./EncryptionMethod").SelectAttrValue("Algorithm", ""); got != xmlenc.AES256GCM.Algorithm() {
		t.Errorf("encrypted with %s", got)
	}
}

// A service provider that follows CNSA 1.0 can log a user in with an
// identity provider that has no policy of its own: the identity provider
// reads what the service provider accepts from its metadata.
func TestCNSA1ServiceProvider(t *testing.T) {
	signKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signCert, err := selfSigned("sign", signKey)
	if err != nil {
		t.Fatal(err)
	}
	encKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	encCert, err := selfSigned("encrypt", encKey)
	if err != nil {
		t.Fatal(err)
	}
	p := newPair(t,
		[]samlidp.Option{samlidp.WithSigningKey(signKey, signCert)},
		[]samlsp.Option{samlsp.WithSigningKey(signKey, signCert), samlsp.WithEncryptionKey(encKey, encCert),
			samlsp.SignAuthnRequests, samlsp.WithAlgorithmPolicy(saml.CNSA1AlgorithmPolicy())})
	if a, _ := p.login(t, nil, testSubject); a.NameID.Value != testSubject.NameID {
		t.Errorf("NameID = %q", a.NameID)
	}

	_, root, _, err := p.tryRespond(t, testSubject)
	if err != nil {
		t.Fatal(err)
	}
	method := root.FindElement("./EncryptedAssertion/EncryptedData//EncryptedKey/EncryptionMethod")
	if method == nil {
		t.Fatal("the assertion is not encrypted")
	}
	if got := method.SelectAttrValue("Algorithm", ""); got != rsaOAEP11 {
		t.Errorf("key transport %s", got)
	}
	if got := method.FindElement("./DigestMethod").SelectAttrValue("Algorithm", ""); got != xmlenc.SHA384.Algorithm() {
		t.Errorf("key transport digest %s", got)
	}
	if got := method.FindElement("./MGF").SelectAttrValue("Algorithm", ""); got != "http://www.w3.org/2009/xmlenc11#mgf1sha384" {
		t.Errorf("mask generation function %s", got)
	}
}

// RSA keys smaller than 2048 bits are refused by default.
func TestDefaultAlgorithmPolicy(t *testing.T) {
	keys(t)
	small, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // a key to refuse
	if err != nil {
		t.Fatal(err)
	}
	cert, err := selfSigned("small", small)
	if err != nil {
		t.Fatal(err)
	}
	sps := samlidp.StaticServiceProviders()
	if _, err := samlidp.New(idpEntityID, sps, samlidp.WithSigningKey(small, cert)); !errors.Is(err, saml.ErrUnsupported) {
		t.Errorf("samlidp.New: %v", err)
	}
	if _, err := samlidp.New(idpEntityID, sps, samlidp.WithSigningKey(small, cert), samlidp.WithAlgorithmPolicy(nil)); err != nil {
		t.Errorf("samlidp.New without a policy: %v", err)
	}
	for name, opt := range map[string]samlsp.Option{
		"signing": samlsp.WithSigningKey(small, cert), "encryption": samlsp.WithEncryptionKey(small, cert),
	} {
		if _, err := samlsp.New(spEntityID, nil, opt); !errors.Is(err, saml.ErrUnsupported) {
			t.Errorf("samlsp.New, %s key: %v", name, err)
		}
		if _, err := samlsp.New(spEntityID, nil, opt, samlsp.WithAlgorithmPolicy(nil)); err != nil {
			t.Errorf("samlsp.New, %s key, without a policy: %v", name, err)
		}
	}

	// The IdP has a small key, which the SP does not accept.
	respond := func(opts ...samlsp.Option) error {
		p := newPair(t, []samlidp.Option{samlidp.WithSigningKey(small, cert), samlidp.WithAlgorithmPolicy(nil)}, opts)
		_, _, _, err := p.tryRespond(t, testSubject)
		return err
	}
	if err := respond(); err == nil || !errors.Is(err, saml.ErrUnsupported) {
		t.Errorf("a Response signed with a 1024-bit key: %v", err)
	}
	if err := respond(samlsp.WithAlgorithmPolicy(nil)); err != nil {
		t.Errorf("without a policy: %v", err)
	}

	// Metadata signed with it is refused as well.
	idp, err := samlidp.New(idpEntityID, sps, samlidp.WithSigningKey(small, cert), samlidp.WithAlgorithmPolicy(nil), samlidp.SignMetadata)
	if err != nil {
		t.Fatal(err)
	}
	md, err := idp.MetadataXML()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := samlidp.ParseMetadata(md, samlidp.WithMetadataSigners(cert)); !errors.Is(err, saml.ErrUnsupported) {
		t.Errorf("ParseMetadata: %v", err)
	}
	_, err = samlidp.ParseMetadata(md, samlidp.WithMetadataSigners(cert), samlidp.WithAlgorithmPolicy(nil))
	if errors.Is(err, saml.ErrUnsupported) || err != nil && strings.Contains(err.Error(), "signature") {
		t.Errorf("ParseMetadata without a policy: %v", err)
	}
}
