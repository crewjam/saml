package saml

import (
	"encoding/xml"
	"strings"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// comparisonAttr returns the Comparison attribute of the
// RequestedAuthnContext in s, and whether it has one.
func comparisonAttr(t *testing.T, s string) (value string, present bool) {
	t.Helper()
	el := spcovParse(t, s)
	if el.Tag != "RequestedAuthnContext" {
		el = el.FindElement("./RequestedAuthnContext")
	}
	assert.Assert(t, el != nil, s)
	attr := el.SelectAttr("Comparison")
	if attr == nil {
		return "", false
	}
	return attr.Value, true
}

// Comparison is optional, and its type has no empty value (saml-core
// §3.3.2.2.1), so an unset one is left out by Element, as by MarshalXML. A
// value that is set is written as it is.
func TestRequestedAuthnContextComparisonWritten(t *testing.T) {
	for _, tc := range []struct {
		name, comparison string
		present          bool
	}{
		{"unset", "", false},
		{"exact", "exact", true},
		{"minimum", "minimum", true},
		{"maximum", "maximum", true},
		{"better", "better", true},
		{"unknown", "stronger", true},
		{"whitespace", " ", true},
	} {
		for kind, rac := range map[string]RequestedAuthnContext{
			"class refs":   {Comparison: tc.comparison, AuthnContextClassRefs: []string{racPPT, racX509}},
			"declarations": {Comparison: tc.comparison, AuthnContextDeclRefs: []string{"https://idp.example.com/decl"}},
		} {
			t.Run(tc.name+" "+kind, func(t *testing.T) {
				marshaled, err := xml.Marshal(rac)
				assert.NilError(t, err)
				for _, written := range []string{string(spcovSerialize(t, rac.Element())), string(marshaled)} {
					value, present := comparisonAttr(t, written)
					assert.Check(t, is.Equal(present, tc.present), written)
					assert.Check(t, is.Equal(value, tc.comparison), written)
				}

				req := AuthnRequest{ID: "id-1", Version: "2.0", IssueInstant: spcovNow, RequestedAuthnContext: &rac}
				written := string(spcovSerialize(t, req.Element()))
				value, present := comparisonAttr(t, written)
				assert.Check(t, is.Equal(present, tc.present), written)
				assert.Check(t, is.Equal(value, tc.comparison), written)

				var got AuthnRequest
				assert.NilError(t, xml.Unmarshal([]byte(written), &got))
				assert.Check(t, is.Equal(got.RequestedAuthnContext.Comparison, tc.comparison))
				assert.Check(t, is.DeepEqual(got.RequestedAuthnContext.ClassRefs(), rac.ClassRefs()))
				assert.Check(t, is.DeepEqual(got.RequestedAuthnContext.AuthnContextDeclRefs, rac.AuthnContextDeclRefs))
			})
		}
	}
}

// An omitted Comparison is still read as unset. So is an empty one, which
// earlier versions of this package sent, and it is not passed on as empty.
func TestRequestedAuthnContextComparisonRead(t *testing.T) {
	const format = `<samlp:RequestedAuthnContext xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"ATTR>` +
		`<saml:AuthnContextClassRef>` + racPPT + `</saml:AuthnContextClassRef></samlp:RequestedAuthnContext>`
	for attr, want := range map[string]string{
		"":                       "",
		` Comparison=""`:         "",
		` Comparison=" "`:        " ",
		` Comparison="minimum"`:  "minimum",
		` Comparison="stronger"`: "stronger",
	} {
		var rac RequestedAuthnContext
		assert.NilError(t, xml.Unmarshal([]byte(strings.Replace(format, "ATTR", attr, 1)), &rac))
		assert.Check(t, is.Equal(rac.Comparison, want), "%q", attr)

		value, present := comparisonAttr(t, string(spcovSerialize(t, rac.Element())))
		assert.Check(t, is.Equal(present, want != ""), "%q", attr)
		assert.Check(t, is.Equal(value, want), "%q", attr)
	}
}

// A request the SP makes without a Comparison is taken as "exact" by an
// enforcing IdP, whether the SP leaves it unset or names it.
func TestRequestedAuthnContextComparisonDefault(t *testing.T) {
	for _, comparison := range []string{"", "exact"} {
		for achieved, want := range map[string]string{racX509: StatusSuccess, racSmartcardPKI: StatusResponder} {
			test := idpErrNewTest(t)
			test.IDP.EnforceRequestedAuthnContext = true
			requested := &RequestedAuthnContext{Comparison: comparison, AuthnContextClassRefs: []string{racX509}}
			status, _ := racAssertedClass(t, test, racServeSSO(t, test, requested, achieved))
			assert.Check(t, is.Equal(status, want), "Comparison %q, achieved %s", comparison, achieved)
		}
	}
}
