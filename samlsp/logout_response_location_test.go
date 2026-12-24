package samlsp

import (
	"encoding/base64"
	"encoding/xml"
	"net/http"
	"net/url"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/testsaml"
)

// ServeSLO answers a LogoutRequest at the ResponseLocation of the IDP's
// endpoint, if it has one (saml-metadata-2.0-os §2.2.2).
func TestServeSLOResponseLocation(t *testing.T) {
	const responseLocation = "https://idp.example.com/slo/response"
	for _, binding := range frontChannelLogoutBindings {
		t.Run(binding, func(t *testing.T) {
			var errs []error
			lt := newFrontChannelLogoutTest(t, binding, &errs)
			services := lt.m.ServiceProvider.IDPMetadata.IDPSSODescriptors[0].SingleLogoutServices
			for i := range services {
				services[i].ResponseLocation = responseLocation
			}
			// Neither another binding's endpoint nor a later one is answered.
			const other = "https://idp.example.com/slo/other"
			lt.m.ServiceProvider.IDPMetadata.IDPSSODescriptors[0].SingleLogoutServices = append(append(
				[]saml.Endpoint{{Binding: "urn:example:binding", Location: other, ResponseLocation: other}}, services...),
				saml.Endpoint{Binding: binding, Location: other, ResponseLocation: other})

			resp := lt.postToSLO(url.Values{
				"SAMLRequest": {lt.signedIDPMessage(t, lt.logoutRequest().Element())},
				"RelayState":  {"idp-state"},
			}, lt.sessionCookie(t, "x"))
			assert.Check(t, is.Len(errs, 0))
			assertSessionDeleted(t, lt, resp)

			var message []byte
			var err error
			if binding == saml.HTTPRedirectBinding {
				assert.Assert(t, is.Equal(resp.Code, http.StatusFound))
				location, parseErr := url.Parse(resp.Header().Get("Location"))
				assert.NilError(t, parseErr)
				assert.Check(t, is.Equal(location.Scheme+"://"+location.Host+location.Path, responseLocation))
				message, err = testsaml.ParseRedirectResponse(location)
			} else {
				assert.Assert(t, is.Equal(resp.Code, http.StatusOK))
				assert.Check(t, is.Contains(resp.Body.String(), `action="`+responseLocation+`"`))
				message, err = base64.StdEncoding.DecodeString(simpleSignFormFields(resp.Body.String())["SAMLResponse"])
			}
			assert.NilError(t, err)
			var logoutResponse saml.LogoutResponse
			assert.NilError(t, xml.Unmarshal(message, &logoutResponse))
			assert.Check(t, is.Equal(logoutResponse.Destination, responseLocation))
			assert.Check(t, is.Equal(logoutResponse.InResponseTo, "id-idp-logout-request"))
		})
	}
}
