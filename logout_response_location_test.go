package saml

import (
	"encoding/base64"
	"encoding/xml"
	"net/url"
	"testing"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/crewjam/saml/testsaml"
)

// saml-metadata-2.0-os §2.2.2 (lines 235-242): responses go to an endpoint's
// ResponseLocation, if it has one, and requests to its Location.
func TestSPLogoutResponseLocation(t *testing.T) {
	const (
		request  = "https://idp.example.com/slo/request"
		response = "https://idp.example.com/slo/response"
		other    = "https://idp.example.com/slo/other"
	)
	// what the IdP offers, for each binding in turn
	for name, tc := range map[string]struct {
		services func(binding, otherBinding string) [][]Endpoint
		want     string
	}{
		"ResponseLocation": {
			services: func(binding, _ string) [][]Endpoint {
				return [][]Endpoint{{{Binding: binding, Location: request, ResponseLocation: response}}}
			},
			want: response,
		},
		"no ResponseLocation": {
			services: func(binding, _ string) [][]Endpoint {
				return [][]Endpoint{{{Binding: binding, Location: request}}}
			},
			want: request,
		},
		"ResponseLocation with a query": {
			services: func(binding, _ string) [][]Endpoint {
				return [][]Endpoint{{{Binding: binding, Location: request, ResponseLocation: response + "?tenant=a"}}}
			},
			want: response + "?tenant=a",
		},
		"other bindings are ignored": {
			services: func(binding, otherBinding string) [][]Endpoint {
				return [][]Endpoint{{
					{Binding: otherBinding, Location: other, ResponseLocation: other},
					{Binding: binding, Location: request, ResponseLocation: response},
				}}
			},
			want: response,
		},
		"a ResponseLocation is not borrowed from another binding": {
			services: func(binding, otherBinding string) [][]Endpoint {
				return [][]Endpoint{{
					{Binding: otherBinding, Location: other, ResponseLocation: other},
					{Binding: binding, Location: request},
				}}
			},
			want: request,
		},
		"the endpoint that receives requests is the one answered": {
			services: func(binding, _ string) [][]Endpoint {
				return [][]Endpoint{{
					{Binding: binding, Location: request},
					{Binding: binding, Location: other, ResponseLocation: other},
				}}
			},
			want: request,
		},
		"second IDPSSODescriptor": {
			services: func(binding, _ string) [][]Endpoint {
				return [][]Endpoint{nil, {{Binding: binding, Location: request, ResponseLocation: response}}}
			},
			want: response,
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := spcovSetup(t)
			e.sp.SignatureMethod = dsig.RSASHA256SignatureMethod
			setServices := func(binding, otherBinding string) {
				descriptor := e.sp.IDPMetadata.IDPSSODescriptors[0]
				e.sp.IDPMetadata.IDPSSODescriptors = nil
				for _, services := range tc.services(binding, otherBinding) {
					descriptor.SingleLogoutServices = services
					e.sp.IDPMetadata.IDPSSODescriptors = append(e.sp.IDPMetadata.IDPSSODescriptors, descriptor)
				}
				assert.Check(t, is.Equal(e.sp.GetSLOBindingLocation(binding), request))
				assert.Check(t, is.Equal(e.sp.sloResponseLocation(binding), tc.want))
			}

			setServices(HTTPRedirectBinding, HTTPPostBinding)
			u, err := e.sp.MakeRedirectLogoutResponse("id-request", "relay")
			assert.NilError(t, err)
			checkLogoutResponseURL(t, u, tc.want)
			assert.Check(t, u.Query().Get("Signature") != "")
			buf, err := testsaml.ParseRedirectResponse(u)
			assert.NilError(t, err)
			checkLogoutResponseMessage(t, buf, tc.want)
			u, err = e.sp.MakeRedirectLogoutRequest("alice", "relay")
			assert.NilError(t, err)
			checkLogoutResponseURL(t, u, request)

			setServices(HTTPPostBinding, HTTPRedirectBinding)
			form, err := e.sp.MakePostLogoutResponse("id-request", "relay")
			assert.NilError(t, err)
			action, fields := formFields(t, form)
			assert.Check(t, is.Equal(action, tc.want))
			buf, err = base64.StdEncoding.DecodeString(fields.Get("SAMLResponse"))
			assert.NilError(t, err)
			checkLogoutResponseMessage(t, buf, tc.want)
			doc := etree.NewDocument()
			assert.NilError(t, doc.ReadFromBytes(buf))
			assert.Check(t, doc.Root().SelectElement("Signature") != nil)
			form, err = e.sp.MakePostLogoutRequest("alice", "relay")
			assert.NilError(t, err)
			action, _ = formFields(t, form)
			assert.Check(t, is.Equal(action, request))

			setServices(HTTPPostSimpleSignBinding, HTTPPostBinding)
			form, err = e.sp.MakeSimpleSignLogoutResponse("id-request", "relay")
			assert.NilError(t, err)
			action, fields = formFields(t, form)
			assert.Check(t, is.Equal(action, tc.want))
			assert.Check(t, fields.Get("Signature") != "")
			buf, err = base64.StdEncoding.DecodeString(fields.Get("SAMLResponse"))
			assert.NilError(t, err)
			checkLogoutResponseMessage(t, buf, tc.want)
		})
	}
}

// checkLogoutResponseURL checks that u is want with only the parameters of
// the HTTP-Redirect binding added.
func checkLogoutResponseURL(t *testing.T, u *url.URL, want string) {
	t.Helper()
	got := *u
	query := got.Query()
	for _, param := range []string{"SAMLRequest", "SAMLResponse", "RelayState", "SigAlg", "Signature"} {
		query.Del(param)
	}
	got.RawQuery = query.Encode()
	assert.Check(t, is.Equal(got.String(), want))
}

func checkLogoutResponseMessage(t *testing.T, message []byte, destination string) {
	t.Helper()
	var resp LogoutResponse
	assert.NilError(t, xml.Unmarshal(message, &resp))
	assert.Check(t, is.Equal(resp.Destination, destination))
	assert.Check(t, is.Equal(resp.InResponseTo, "id-request"))
}

func TestSPLogoutResponseLocationWithoutEndpoint(t *testing.T) {
	assert.Check(t, is.Equal((&ServiceProvider{}).sloResponseLocation(HTTPPostBinding), ""))
	sp := ServiceProvider{IDPMetadata: &EntityDescriptor{IDPSSODescriptors: []IDPSSODescriptor{{}}}}
	sp.IDPMetadata.IDPSSODescriptors[0].SingleLogoutServices = []Endpoint{
		{Binding: HTTPRedirectBinding, Location: "https://idp.example.com/a", ResponseLocation: "https://idp.example.com/b"},
	}
	assert.Check(t, is.Equal(sp.sloResponseLocation(HTTPPostBinding), ""))
}
