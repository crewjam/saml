package saml

import (
	"crypto/rsa"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
	"gotest.tools/v3/golden"
)

// TestIDPAttributeValueXMLUndeclaredPrefix plays a broker: a ServiceProvider
// receives attributes and an IdentityProvider asserts them again. The XML of
// a received attribute value may use a namespace prefix that is declared
// nowhere, because ParseResponse lets it through when the assertion is not
// covered by an XML signature (here: HTTP-POST-SimpleSign). No assertion
// can be canonicalized with such a value in it, so none must be issued:
// MakeAssertionEl has to return an error, reported by ServeSSO, and must
// not panic.
func TestIDPAttributeValueXMLUndeclaredPrefix(t *testing.T) {
	clock := dsig.NewFakeClockAt(spcovNow)
	idpKey := mustParsePrivateKey(golden.Get(t, "idp_key.pem")).(*rsa.PrivateKey)
	idpCert := mustParseCertificate(golden.Get(t, "idp_cert.pem"))

	// Towards the upstream IdP the broker is a service provider...
	upstream := &spcovEnv{
		sp: &ServiceProvider{
			MetadataURL: mustParseURL("https://sp.example.com/saml/metadata"),
			AcsURL:      mustParseURL("https://sp.example.com/saml/acs"),
			IDPMetadata: spcovIDPMetadata(idpCert),
			Clock:       clock,
		},
		idpKey:  idpKey,
		idpCert: idpCert,
	}

	// ... and towards the application it is the identity provider.
	var session *Session
	var gotStatus int
	var gotErr error
	idp := IdentityProvider{
		Key:         idpKey,
		Certificate: idpCert,
		MetadataURL: mustParseURL("https://broker.example.com/saml/metadata"),
		SSOURL:      mustParseURL("https://broker.example.com/saml/sso"),
		Clock:       clock,
		Rand:        &testRandomReader{},
		SessionProvider: &mockSessionProvider{
			GetSessionFunc: func(http.ResponseWriter, *http.Request, *IdpAuthnRequest) *Session {
				return session
			},
		},
		OnError: func(_ http.ResponseWriter, _ *http.Request, status int, err error) {
			gotStatus, gotErr = status, err
		},
	}
	application := ServiceProvider{
		MetadataURL: mustParseURL("https://app.example.com/saml/metadata"),
		AcsURL:      mustParseURL("https://app.example.com/saml/acs"),
		IDPMetadata: idp.Metadata(),
		Clock:       clock,
		Rand:        &testRandomReader{},
	}
	idp.ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ *http.Request, entityID string) (*EntityDescriptor, error) {
			if entityID != application.MetadataURL.String() {
				return nil, os.ErrNotExist
			}
			return application.Metadata(), nil
		},
	}

	for _, tc := range []struct {
		name    string
		value   string // what the upstream IdP puts inside the AttributeValue
		wantErr string
	}{
		{
			name:  "prefix declared",
			value: `<a:street xmlns:a="urn:address">1 Main St</a:street>`,
		},
		{
			name:    "prefix not declared",
			value:   `<a:street>1 Main St</a:street>`,
			wantErr: "cannot canonicalize assertion: undeclared namespace prefix: 'a'",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sent := upstream.assertion()
			sent.AttributeStatements = []AttributeStatement{{Attributes: []Attribute{{
				Name:   "address",
				Values: []AttributeValue{{Value: "STREET"}},
			}}}}
			responseEl := upstream.response().Element()
			responseEl.AddChild(sent.Element())
			responseXML := strings.Replace(string(spcovSerialize(t, responseEl)), "STREET", tc.value, 1)
			assert.Assert(t, is.Contains(responseXML, tc.value))
			msg := simpleSignMsg{param: "SAMLResponse", xml: []byte(responseXML), sigAlg: dsig.RSASHA256SignatureMethod, key: idpKey}
			received, err := upstream.sp.ParseResponse(simpleSignPost(t, upstream.sp.AcsURL.String(), msg.values(t)), []string{spcovRequestID})
			assert.NilError(t, err)
			assert.Assert(t, is.Contains(received.AttributeStatements[0].Attributes[0].Values[0].XML, "<a:street"))

			session = &Session{
				ID:               "f00df00df00d",
				NameID:           received.Subject.NameID.Value,
				CustomAttributes: received.AttributeStatements[0].Attributes,
			}
			for _, signing := range []ResponseSigning{SignResponseAndAssertion, SignAssertionOnly, SignResponseOnly} {
				idp.ResponseSigning = signing
				gotStatus, gotErr = 0, nil
				requestURL, err := application.MakeRedirectAuthenticationRequest("relay")
				assert.NilError(t, err)
				w := httptest.NewRecorder()
				idp.ServeSSO(w, httptest.NewRequest(http.MethodGet, requestURL.String(), nil))

				if tc.wantErr != "" {
					assert.Check(t, is.Equal(http.StatusInternalServerError, gotStatus))
					assert.Check(t, is.ErrorContains(gotErr, tc.wantErr))
					assert.Check(t, !strings.Contains(w.Body.String(), "SAMLResponse"))
					continue
				}
				assert.NilError(t, gotErr)
				assert.Assert(t, is.Equal(http.StatusOK, w.Code))
				_, form := formFields(t, w.Body.Bytes())
				responseBuf, err := base64.StdEncoding.DecodeString(form.Get("SAMLResponse"))
				assert.NilError(t, err)
				doc := etree.NewDocument()
				assert.NilError(t, doc.ReadFromBytes(responseBuf))
				street := doc.FindElement("/Response/Assertion/AttributeStatement/Attribute[@Name='address']/AttributeValue/street")
				assert.Assert(t, street != nil, string(responseBuf))
				assert.Check(t, is.Equal("urn:address", street.NamespaceURI()))
				assert.Check(t, is.Equal("1 Main St", street.Text()))
			}
		})
	}
}
