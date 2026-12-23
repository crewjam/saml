package samlidp_test

import (
	"context"
	"crypto/mlkem"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/x/samlidp"
	"github.com/crewjam/saml/x/samlsp"
	"github.com/crewjam/saml/xmlenc"
)

func TestMLKEMLogin(t *testing.T) {
	keys(t)
	key768, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	key1024, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatal(err)
	}
	policy := &saml.AlgorithmPolicy{MinRSAKeySize: 2048, AllowExperimentalMLKEM: true}
	spOpts := []samlsp.Option{samlsp.WithEncryptionKey(spKey, spCert), samlsp.WithAlgorithmPolicy(policy)}
	for _, tc := range []struct {
		name string
		key  samlsp.Option
		idp  []samlidp.Option
		want string
	}{
		{"768", samlsp.WithExperimentalMLKEMKeys(key768), []samlidp.Option{samlidp.WithAlgorithmPolicy(policy)}, xmlenc.MLKEM768Algorithm},
		{"1024", samlsp.WithExperimentalMLKEMKeys(key1024, key768), []samlidp.Option{samlidp.WithAlgorithmPolicy(policy)}, xmlenc.MLKEM1024Algorithm},
		// An IdP where it is not enabled encrypts to the certificate.
		{"IdP without", samlsp.WithExperimentalMLKEMKeys(key1024), nil, "http://www.w3.org/2009/xmlenc11#rsa-oaep"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPair(t, tc.idp, append([]samlsp.Option{tc.key}, spOpts...))
			p.login(t, nil, testSubject)

			ctx := context.Background()
			msg, err := p.sp.AuthnRequest(ctx, "")
			if err != nil {
				t.Fatal(err)
			}
			req, err := p.idp.ParseAuthnRequest(ctx, browserRequest(t, msg))
			if err != nil {
				t.Fatal(err)
			}
			resp, err := p.idp.Response(ctx, req, testSubject)
			if err != nil {
				t.Fatal(err)
			}
			xml, err := base64.StdEncoding.DecodeString(formOf(t, resp).Get("SAMLResponse"))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(xml), tc.want) || strings.Contains(string(xml), testSubject.NameID) {
				t.Errorf("the Response is not encrypted with %s: %s", tc.want, xml)
			}
		})
	}

	for name, opts := range map[string][]samlsp.Option{
		"not enabled":  {samlsp.WithExperimentalMLKEMKeys(key768)},
		"nil key":      {samlsp.WithExperimentalMLKEMKeys(nil), samlsp.WithAlgorithmPolicy(policy)},
		"block cipher": {samlsp.WithExperimentalMLKEMKeys(key768), samlsp.WithAlgorithmPolicy(&saml.AlgorithmPolicy{AllowExperimentalMLKEM: true, BlockCiphers: []string{}})},
	} {
		if _, err := samlsp.New(spEntityID, nil, opts...); err == nil {
			t.Errorf("%s: samlsp.New succeeded", name)
		}
	}
	_, err = samlsp.New(spEntityID, nil, samlsp.WithExperimentalMLKEMKeys(key768), samlsp.WithAlgorithmPolicy(&saml.AlgorithmPolicy{AllowExperimentalMLKEM: true, KeyTransports: []string{}}))
	if !errors.Is(err, saml.ErrUnsupported) {
		t.Errorf("samlsp.New: %v", err)
	}
}
