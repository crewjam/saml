package saml

import (
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/crewjam/saml/xmlenc"
)

// Nothing is encrypted to an entity whose metadata lists key transport
// algorithms, or block ciphers, but none that can be used and that the
// policy allows. Metadata Profile for Algorithm Support §2.5: the choice is
// free only "in the absence of an element describing support".
func TestIncompatibleEncryptionMethodsAreRefused(t *testing.T) {
	strict := CNSA1AlgorithmPolicy()
	strict.MinRSAKeySize = 0
	const rsa15, tripleDES = "http://www.w3.org/2001/04/xmlenc#rsa-1_5", "http://www.w3.org/2001/04/xmlenc#tripledes-cbc"
	for _, tc := range []struct {
		name    string
		policy  *AlgorithmPolicy
		methods []string
		ok      bool
	}{
		{"nothing listed", nil, nil, true},
		{"nothing listed, policy", strict, nil, true},
		{"unknown kinds listed", nil, []string{"urn:x"}, true},
		{"usable after unusable", nil, []string{rsa15, algorithmRSAOAEPMGF1P, tripleDES, xmlenc.AES128GCM.Algorithm()}, true},
		{"usable after refused, policy", strict, []string{algorithmRSAOAEPMGF1P, algorithmRSAOAEP11, xmlenc.AES128CBC.Algorithm(), xmlenc.AES256GCM.Algorithm()}, true},

		{"only PKCS#1 v1.5", nil, []string{rsa15}, false},
		{"only 3DES", nil, []string{tripleDES}, false},
		{"key transport unusable, block cipher usable", nil, []string{rsa15, xmlenc.AES256GCM.Algorithm()}, false},
		{"block cipher unusable, key transport usable", nil, []string{algorithmRSAOAEPMGF1P, tripleDES}, false},
		{"key transport refused by the policy", strict, []string{algorithmRSAOAEPMGF1P}, false},
		{"block cipher refused by the policy", strict, []string{xmlenc.AES128CBC.Algorithm(), xmlenc.AES128GCM.Algorithm()}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var methods []EncryptionMethod
			for _, algorithm := range tc.methods {
				methods = append(methods, EncryptionMethod{Algorithm: algorithm})
			}
			list := func(keyDescriptors []KeyDescriptor) {
				for i := range keyDescriptors {
					keyDescriptors[i].EncryptionMethods = methods
				}
			}
			check := func(what string, err error) {
				t.Helper()
				if tc.ok {
					assert.Check(t, err, what)
				} else {
					assert.Check(t, is.ErrorIs(err, ErrUnsupported), what)
				}
			}

			test := newSLOTest(t)
			// The default key of the IdP is too small for RSA-OAEP with SHA-384.
			test.IDP.Key, test.IDP.Certificate = test.SP.Key, test.SP.Certificate
			test.SP.IDPMetadata = test.IDP.Metadata()
			authReq, err := test.SP.MakeAuthenticationRequest(test.IDP.SSOURL.String(), HTTPPostBinding, HTTPPostBinding)
			assert.NilError(t, err)
			req, err := NewIdpAuthnRequest(&test.IDP, postForm(t, authReq.Post("")))
			assert.NilError(t, err)
			assert.NilError(t, req.Validate())
			test.IDP.AlgorithmPolicy, test.SP.AlgorithmPolicy = tc.policy, tc.policy
			list(req.SPSSODescriptor.KeyDescriptors)
			assert.NilError(t, DefaultAssertionMaker{}.MakeAssertion(req, &Session{ID: "s", UserName: "alice"}))
			_, err = req.assertionEncrypter(methods)
			check("choice for an assertion", err)

			metadata := test.SP.Metadata()
			list(metadata.SPSSODescriptors[0].KeyDescriptors)
			encryptedID, _, err := test.IDP.encryptLogoutIdentifier(&NameID{Value: "alice"}, metadata)
			check("IdP's logout NameID", err)
			assert.Check(t, is.Equal(encryptedID != nil, tc.ok))

			list(test.SP.IDPMetadata.IDPSSODescriptors[0].KeyDescriptors)
			logout := &LogoutRequest{NameID: &NameID{Value: "alice"}}
			err = test.SP.EncryptLogoutRequestNameID(logout)
			check("SP's logout NameID", err)
			assert.Check(t, is.Equal(logout.EncryptedID != nil, tc.ok))

			if tc.policy == nil { // The policy refuses the IdP's own signature.
				err = req.MakeAssertionEl()
				check("assertion", err)
				assert.Check(t, is.Equal(req.AssertionEl != nil, tc.ok))
			}
		})
	}
}
