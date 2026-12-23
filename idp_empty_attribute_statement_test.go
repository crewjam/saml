package saml

import (
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// saml-core §2.7.3: an AttributeStatement holds one or more attributes, so
// the assertion for a session with none has no AttributeStatement.
func TestDefaultAssertionMakerWithoutAttributes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		session *Session
		want    int
	}{
		{"no attributes", &Session{ID: "s", NameID: "alice", Index: "i"}, 0},
		{"one attribute", &Session{ID: "s", NameID: "alice", Index: "i", UserEmail: "alice@example.com"}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			authReq, err := test.SP.MakeAuthenticationRequest(test.IDP.SSOURL.String(), HTTPPostBinding, HTTPPostBinding)
			assert.NilError(t, err)
			req, err := NewIdpAuthnRequest(&test.IDP, postForm(t, authReq.Post("")))
			assert.NilError(t, err)
			assert.NilError(t, req.Validate())
			// The SP's metadata must not ask for attributes either.
			req.SPSSODescriptor.AttributeConsumingServices = nil

			assert.NilError(t, DefaultAssertionMaker{}.MakeAssertion(req, tc.session))
			assert.Check(t, is.Len(req.Assertion.AttributeStatements, tc.want))
			assert.Check(t, is.Len(req.Assertion.Element().FindElements("./AttributeStatement"), tc.want))
		})
	}
}
