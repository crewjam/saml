package saml

import (
	"net/http"
	"strings"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// Finding the assertion consumer service for an AuthnRequest, which needs
// no signature, neither parses the Location nor makes a copy of each
// endpoint that the service provider's metadata lists.
func TestIDPACSSearchDoesNotParseEveryLocation(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	metadata := test.SP.Metadata()
	services := &metadata.SPSSODescriptors[0].AssertionConsumerServices
	for range 10000 {
		*services = append(*services, IndexedEndpoint{
			Binding:  HTTPArtifactBinding,
			Location: "https://sp.example.com/" + strings.Repeat(`"`, 100),
			Index:    1,
		})
	}
	isDefault := false
	*services = append(*services,
		IndexedEndpoint{Binding: HTTPArtifactBinding, Location: "https://sp.example.com/artifact", Index: 2},
		IndexedEndpoint{Binding: HTTPPostBinding, Location: "https://sp.example.com/last", Index: 3, IsDefault: &isDefault},
	)
	test.IDP.ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(*http.Request, string) (*EntityDescriptor, error) { return metadata, nil },
	}

	const issuer = `<Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">https://sp.example.com/saml2/metadata</Issuer>`
	for _, tc := range []struct {
		name       string
		attributes string
		strict     bool
		location   string
		err        error
	}{
		{
			name:       "unknown index and unknown URL",
			attributes: `AssertionConsumerServiceIndex="9" AssertionConsumerServiceURL="https://sp.example.com/unknown"`,
			err:        ErrUnknownAssertionConsumerService,
		},
		{
			name:       "unknown index and the URL of the last but one endpoint",
			attributes: `AssertionConsumerServiceIndex="9" AssertionConsumerServiceURL="https://sp.example.com/artifact"`,
			location:   "https://sp.example.com/artifact",
		},
		{
			name:       "URL with a binding that no endpoint there has",
			attributes: `AssertionConsumerServiceURL="https://sp.example.com/artifact" ProtocolBinding="` + HTTPPostBinding + `"`,
			strict:     true,
			err:        errUnsupportedACSBinding,
		},
		{
			name:       "index of the last endpoint",
			attributes: `AssertionConsumerServiceIndex="3"`,
			location:   "https://sp.example.com/last",
		},
		{
			name:     "default endpoint",
			location: "https://sp.example.com/saml2/acs",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			test.IDP.StrictACSBinding = tc.strict
			buffer := []byte(`<AuthnRequest xmlns="urn:oasis:names:tc:SAML:2.0:protocol" ID="a" Version="2.0"` +
				` IssueInstant="2015-12-01T01:57:09Z" ` + tc.attributes + `>` + issuer + `</AuthnRequest>`)
			allocs := testing.AllocsPerRun(1, func() {
				req := &IdpAuthnRequest{IDP: &test.IDP, RequestBuffer: buffer, Now: TimeNow()}
				err := req.Validate()
				if tc.err != nil {
					assert.Check(t, is.ErrorIs(err, tc.err))
					return
				}
				assert.NilError(t, err)
				assert.Check(t, is.Equal(tc.location, req.ACSEndpoint.Location))
			})
			assert.Check(t, allocs < 1000, "%v allocations", allocs)
		})
	}
}

// Finding the SingleLogoutService at which to answer a LogoutRequest parses
// the location of an endpoint only when that endpoint could be used: the
// first usable one, and the first that has the binding of the request.
func TestIDPSLOEndpointSearchDoesNotParseEveryLocation(t *testing.T) {
	services := make([]Endpoint, 0, 10002)
	services = append(services, Endpoint{Binding: HTTPRedirectBinding, Location: "javascript:alert(1)"})
	for range 10000 {
		services = append(services, Endpoint{
			Binding:  HTTPRedirectBinding,
			Location: "https://sp.example.com/" + strings.Repeat(`"`, 100),
		})
	}
	services = append(services, Endpoint{Binding: HTTPPostBinding, Location: "https://sp.example.com/slo"})
	metadata := &EntityDescriptor{SPSSODescriptors: []SPSSODescriptor{{SSODescriptor: SSODescriptor{SingleLogoutServices: services}}}}

	for binding, want := range map[string]Endpoint{
		HTTPRedirectBinding:       services[1],
		HTTPPostBinding:           services[len(services)-1],
		HTTPPostSimpleSignBinding: services[len(services)-1],
		"":                        services[1],
	} {
		req := &IdpLogoutRequest{Binding: binding, ServiceProviderMetadata: metadata}
		allocs := testing.AllocsPerRun(1, func() {
			endpoint, err := req.sloEndpoint()
			assert.NilError(t, err)
			assert.Check(t, is.DeepEqual(want, *endpoint))
			assert.Check(t, endpoint != &services[1] && endpoint != &services[len(services)-1], "the endpoint aliases the metadata")
		})
		assert.Check(t, allocs < 100, "binding %q: %v allocations", binding, allocs)
	}
}
