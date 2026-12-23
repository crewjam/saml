package saml

import (
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/crewjam/saml/internal/xmlroundtrip"
)

// authnRequestWithExtensions returns an unsigned AuthnRequest whose
// samlp:Extensions element has the attributes and content given.
func authnRequestWithExtensions(attrs, content string) []byte {
	return []byte(`<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="id-1" Version="2.0" IssueInstant="2015-12-01T01:57:09Z">` +
		`<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">https://sp.example.com/saml2/metadata</saml:Issuer>` +
		`<samlp:Extensions` + attrs + `>` + content + `</samlp:Extensions>` +
		`</samlp:AuthnRequest>`)
}

// repeatedAttributes returns count attributes, each named by format and
// its index.
func repeatedAttributes(format string, count int) string {
	var b strings.Builder
	for i := 0; i < count; i++ {
		fmt.Fprintf(&b, format, i)
	}
	return b.String()
}

// What an element kept as an *etree.Element costs to decode grew with the
// square of the number of its attributes: 40,000 attributes (440 KB) on the
// samlp:Extensions of an unsigned AuthnRequest kept ServeSSO busy for 5
// seconds, and so did 8,000 attributes with undeclared prefixes (104 KB).
// encoding/xml reports an undeclared prefix as the namespace, so each of
// those gets a generated prefix and a declaration that xmlroundtrip.Validate
// has not counted.
func TestEtreeElementAttributeLimits(t *testing.T) {
	const plain, prefixed, otherPrefixed = ` a%d=""`, ` p%d:a=""`, ` q%d:a=""`
	// samlp, which the AuthnRequest declares, takes one generated prefix.
	generated := xmlroundtrip.MaxNamespacesInScope - 1

	for _, tc := range []struct {
		name           string
		attrs, content string
		want           error
	}{
		{
			name:  "attributes at the limit",
			attrs: repeatedAttributes(plain, maxEtreeElementAttributes),
		},
		{
			name:  "one attribute too many",
			attrs: repeatedAttributes(plain, maxEtreeElementAttributes+1),
			want:  errTooManyAttributes,
		},
		{
			name:    "one attribute too many on a descendant",
			content: `<a><b` + repeatedAttributes(plain, maxEtreeElementAttributes+1) + `/></a>`,
			want:    errTooManyAttributes,
		},
		{
			name:  "generated namespaces at the limit",
			attrs: repeatedAttributes(prefixed, generated),
		},
		{
			name:  "one generated namespace too many",
			attrs: repeatedAttributes(prefixed, generated+1),
			want:  xmlroundtrip.ErrTooManyNamespaces,
		},
		{
			name:    "one generated namespace too many in scope at a child",
			attrs:   repeatedAttributes(prefixed, generated),
			content: `<a q:a=""/>`,
			want:    xmlroundtrip.ErrTooManyNamespaces,
		},
		{
			name:    "generated namespaces of siblings are not in scope together",
			content: strings.Repeat(`<a`+repeatedAttributes(otherPrefixed, generated)+`/>`, 3),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var req AuthnRequest
			err := xml.Unmarshal(authnRequestWithExtensions(tc.attrs, tc.content), &req)
			if tc.want != nil {
				assert.Check(t, errors.Is(err, tc.want), "%v", err)
				return
			}
			assert.NilError(t, err)
			assert.Check(t, is.Equal("Extensions", req.Extensions.Tag))
		})
	}

	// Within the limits the generated prefixes are what they were.
	var req AuthnRequest
	assert.NilError(t, xml.Unmarshal(authnRequestWithExtensions(repeatedAttributes(prefixed, generated), ""), &req))
	assert.Check(t, is.Equal("urn:oasis:names:tc:SAML:2.0:protocol", req.Extensions.NamespaceURI()))
	assert.Check(t, is.Equal("ns0", req.Extensions.Space))
	for i := 0; i < generated; i++ {
		attr := req.Extensions.SelectAttr(fmt.Sprintf("ns%d:a", i+1))
		assert.Assert(t, attr != nil, "ns%d:a", i+1)
		assert.Check(t, is.Equal(fmt.Sprintf("p%d", i), attr.NamespaceURI()))
	}
}

// The identity provider refuses such a request as malformed, whoever sent
// it: the Extensions are decoded before the Issuer or a signature is looked
// at.
func TestIDPRefusesAuthnRequestOverEtreeElementAttributeLimits(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	for _, tc := range []struct {
		name  string
		attrs string
		want  error
	}{
		{
			name:  "attributes",
			attrs: repeatedAttributes(` a%d=""`, maxEtreeElementAttributes+1),
			// xmlroundtrip.Validate, which runs first, has the same limit.
			want: xmlroundtrip.ErrTooManyAttributes,
		},
		{
			name:  "attributes with undeclared prefixes",
			attrs: repeatedAttributes(` p%d:a=""`, xmlroundtrip.MaxNamespacesInScope),
			want:  xmlroundtrip.ErrTooManyNamespaces,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(authnRequestWithExtensions(tc.attrs, ""))}}
			newRequest := func() *http.Request {
				r := httptest.NewRequest(http.MethodPost, test.IDP.SSOURL.String(), strings.NewReader(form.Encode()))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				return r
			}

			req, err := NewIdpAuthnRequest(&test.IDP, newRequest())
			assert.NilError(t, err)
			err = req.Validate()
			assert.Check(t, errors.Is(err, ErrMalformedMessage), "%v", err)
			assert.Check(t, errors.Is(err, tc.want), "%v", err)

			w := httptest.NewRecorder()
			test.IDP.ServeSSO(w, newRequest())
			assert.Check(t, is.Equal(http.StatusBadRequest, w.Code))
		})
	}
}
