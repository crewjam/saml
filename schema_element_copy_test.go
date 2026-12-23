package saml

import (
	"crypto/x509"
	"encoding/xml"
	"testing"

	"github.com/beevik/etree"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
	"gotest.tools/v3/golden"
)

// A received assertion that two Responses relay, in Advice or in Evidence,
// keeps its Signature in both of them: building the second Response leaves
// the first, which is already signed, as it was.
func TestIDPResponsesShareReceivedAssertion(t *testing.T) {
	var received Response
	assert.NilError(t, xml.Unmarshal(golden.Get(t, "TestSPRealWorldAssertionSignedNotResponse_response"), &received))
	upstream := *received.Assertion
	assert.Assert(t, upstream.Signature != nil)

	for _, tc := range []struct {
		name string
		hold func(a *Assertion)
		path string
	}{
		{
			name: "Advice",
			hold: func(a *Assertion) { a.Advice = &Advice{Assertions: []Assertion{upstream}} },
			path: "./Assertion/Advice/Assertion/Signature",
		},
		{
			name: "Evidence",
			hold: func(a *Assertion) {
				a.AuthzDecisionStatements = []AuthzDecisionStatement{{
					Resource: "https://sp.example.com/",
					Decision: AuthzDecisionPermit,
					Actions:  []Action{{Namespace: "urn:oasis:names:tc:SAML:1.0:action:rwedc", Value: "Read"}},
					Evidence: &Evidence{Assertions: []Assertion{upstream}},
				}}
			},
			path: "./Assertion/AuthzDecisionStatement/Evidence/Assertion/Signature",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			test := idpcovNewTest(t)
			respond := func() *IdpAuthnRequest {
				req := idpcovRequest(t, test)
				assert.NilError(t, DefaultAssertionMaker{}.MakeAssertion(req, &Session{ID: "x", NameID: "alice"}))
				tc.hold(req.Assertion)
				assert.NilError(t, req.MakeResponse())
				return req
			}
			first := respond()
			second := respond() // built while first is still waiting to be sent

			for _, req := range []*IdpAuthnRequest{first, second} {
				assert.Check(t, is.Len(req.ResponseEl.FindElements(tc.path), 1))
				_, err := verifiedEnvelopedElement(req.ResponseEl, []*x509.Certificate{test.IDP.Certificate}, nil)
				assert.Check(t, err)
			}
			assert.Check(t, upstream.Signature.Parent() == nil)
		})
	}
}

// Element does not move the elements a caller supplies: each tree built
// from a message gets its own copy, and the caller's element stays put.
func TestElementCopiesCallerElements(t *testing.T) {
	type message interface{ Element() *etree.Element }

	for _, tc := range []struct {
		name  string
		build func(supplied *etree.Element) message
	}{
		{"LogoutRequest.Signature", func(el *etree.Element) message { return &LogoutRequest{Signature: el} }},
		{"LogoutRequest.BaseID", func(el *etree.Element) message { return &LogoutRequest{BaseID: el} }},
		{"LogoutRequest.EncryptedID", func(el *etree.Element) message { return &LogoutRequest{EncryptedID: el} }},
		{"LogoutResponse.Signature", func(el *etree.Element) message { return &LogoutResponse{Signature: el} }},
		{"AuthnRequest.Signature", func(el *etree.Element) message { return &AuthnRequest{Signature: el} }},
		{"ArtifactResolve.Signature", func(el *etree.Element) message { return &ArtifactResolve{Signature: el} }},
		{"ArtifactResponse.Signature", func(el *etree.Element) message { return &ArtifactResponse{Signature: el} }},
		{"AttributeQuery.Signature", func(el *etree.Element) message { return &AttributeQuery{Signature: el} }},
		{"Response.Signature", func(el *etree.Element) message { return &Response{Signature: el} }},
		{"Response.EncryptedAssertion", func(el *etree.Element) message { return &Response{EncryptedAssertion: el} }},
		{"Assertion.Signature", func(el *etree.Element) message { return &Assertion{Signature: el} }},
		{"StatusDetail.Children", func(el *etree.Element) message { return StatusDetail{Children: []*etree.Element{el}} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			supplied := etree.NewElement("x:Supplied")
			supplied.CreateAttr("xmlns:x", "urn:example:supplied")
			m := tc.build(supplied)

			first := m.Element()
			second := m.Element()
			assert.Check(t, is.Len(first.FindElements("./Supplied"), 1))
			assert.Check(t, is.Len(second.FindElements("./Supplied"), 1))
			assert.Check(t, supplied.Parent() == nil)
		})
	}
}
