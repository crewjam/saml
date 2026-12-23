package saml

import (
	"encoding/xml"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/crewjam/saml/testsaml"
)

// saml-profiles §4.4.4.1: the identifier in a LogoutRequest must match the
// one the IdP issued. WithNameID sends it with its Format and qualifiers.
func TestWithNameID(t *testing.T) {
	test := newSLOTest(t)
	issued := NameID{
		Format:          string(EmailAddressNameIDFormat),
		NameQualifier:   "https://idp.example.com/",
		SPNameQualifier: "https://affiliation.example.com/",
		Value:           "alice@example.com",
	}

	req, err := test.SP.MakeLogoutRequest(test.IDP.LogoutURL.String(), issued.Value, WithNameID(issued))
	assert.NilError(t, err)
	assert.Check(t, is.DeepEqual(issued, *req.NameID))

	location, err := test.SP.MakeRedirectLogoutRequest(issued.Value, "", WithNameID(issued))
	assert.NilError(t, err)
	buf, err := testsaml.ParseRedirectRequest(location)
	assert.NilError(t, err)
	var parsed LogoutRequest
	assert.NilError(t, xml.Unmarshal(buf, &parsed))
	assert.Check(t, is.Equal(issued.Format, parsed.NameID.Format))
	assert.Check(t, is.Equal(issued.NameQualifier, parsed.NameID.NameQualifier))
	assert.Check(t, is.Equal(issued.SPNameQualifier, parsed.NameID.SPNameQualifier))
	assert.Check(t, is.Equal(issued.Value, parsed.NameID.Value))

	// The option keeps its own copy.
	opt := WithNameID(issued)
	first := test.SP.makeUnsignedLogoutRequest("https://idp.example.com/slo", "", opt)
	first.NameID.Value = "mallory"
	second := test.SP.makeUnsignedLogoutRequest("https://idp.example.com/slo", "", opt)
	assert.Check(t, is.Equal(issued.Value, second.NameID.Value))
}

// saml-profiles §4.4.4.1 (erratum E38): a session participant must include at
// least one SessionIndex. RequireLogoutSessionIndex refuses to do otherwise,
// with every binding.
func TestRequireLogoutSessionIndex(t *testing.T) {
	test := newSLOTest(t)
	const slo = "https://idp.example.com/slo"
	test.SP.IDPMetadata.IDPSSODescriptors[0].SingleLogoutServices = []Endpoint{
		{Binding: HTTPRedirectBinding, Location: slo},
		{Binding: HTTPPostBinding, Location: slo},
		{Binding: HTTPPostSimpleSignBinding, Location: slo},
		{Binding: SOAPBinding, Location: slo},
	}
	for name, makeRequest := range map[string]func(opts ...LogoutRequestOption) error{
		"MakeLogoutRequest": func(opts ...LogoutRequestOption) error {
			_, err := test.SP.MakeLogoutRequest(slo, "alice", opts...)
			return err
		},
		"MakeRedirectLogoutRequest": func(opts ...LogoutRequestOption) error {
			_, err := test.SP.MakeRedirectLogoutRequest("alice", "", opts...)
			return err
		},
		"MakePostLogoutRequest": func(opts ...LogoutRequestOption) error {
			_, err := test.SP.MakePostLogoutRequest("alice", "", opts...)
			return err
		},
		"MakeSimpleSignLogoutRequest": func(opts ...LogoutRequestOption) error {
			_, err := test.SP.MakeSimpleSignLogoutRequest("alice", "", opts...)
			return err
		},
		"MakeSOAPLogoutRequest": func(opts ...LogoutRequestOption) error {
			_, err := test.SP.MakeSOAPLogoutRequest(NameID{Value: "alice"}, opts...)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			test.SP.RequireLogoutSessionIndex = false
			assert.Check(t, makeRequest())

			test.SP.RequireLogoutSessionIndex = true
			assert.Check(t, is.ErrorIs(makeRequest(), ErrMissingElement))
			assert.Check(t, is.ErrorIs(makeRequest(WithSessionIndexes("")), ErrMissingElement))
			assert.Check(t, makeRequest(WithSessionIndex("index-1")))
		})
	}
}
