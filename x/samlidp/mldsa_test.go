//go:build go1.27

package samlidp_test

import (
	"crypto/mldsa"
	"errors"
	"testing"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/x/samlidp"
	"github.com/crewjam/saml/x/samlsp"
)

// A login where both parties sign with ML-DSA, by each binding that carries
// a request.
func TestMLDSALogin(t *testing.T) {
	keys(t)
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := selfSigned("ml-dsa", key)
	if err != nil {
		t.Fatal(err)
	}
	policy := &saml.AlgorithmPolicy{MinRSAKeySize: 2048, AllowExperimentalMLDSA: true}
	p := newPair(t,
		[]samlidp.Option{samlidp.WithSigningKey(key, cert), samlidp.WithAlgorithmPolicy(policy)},
		[]samlsp.Option{samlsp.WithSigningKey(key, cert), samlsp.WithEncryptionKey(spKey, spCert),
			samlsp.SignAuthnRequests, samlsp.WithAlgorithmPolicy(policy)})
	for _, binding := range []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding} {
		if a, _ := p.login(t, []samlsp.AuthnOption{samlsp.WithBinding(binding)}, testSubject); a.NameID.Value != testSubject.NameID {
			t.Errorf("%s: NameID = %q", binding, a.NameID.Value)
		}
	}

	// It must be enabled.
	if _, err := samlidp.New(idpEntityID, samlidp.StaticServiceProviders(), samlidp.WithSigningKey(key, cert)); !errors.Is(err, saml.ErrUnsupported) {
		t.Errorf("samlidp.New: %v", err)
	}
	if _, err := samlsp.New(spEntityID, nil, samlsp.WithSigningKey(key, cert)); !errors.Is(err, saml.ErrUnsupported) {
		t.Errorf("samlsp.New: %v", err)
	}
	p = newPair(t, []samlidp.Option{samlidp.WithSigningKey(key, cert), samlidp.WithAlgorithmPolicy(policy)}, nil)
	if _, _, _, err := p.tryRespond(t, testSubject); !errors.Is(err, saml.ErrUnsupported) {
		t.Errorf("a Response signed with ML-DSA: %v", err)
	}
}
