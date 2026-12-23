package saml

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"gotest.tools/v3/assert"
)

// saml-metadata-2.0-os §4.3.1: metadata must not be relied on past its
// validUntil. With RejectExpiredSPMetadata the IdP refuses requests from,
// and messages to, a service provider whose metadata has expired; without
// it (the default) such metadata is still used, as before.
func TestRejectExpiredSPMetadata(t *testing.T) {
	expireEntity := func(md *EntityDescriptor) *EntityDescriptor {
		md.ValidUntil = TimeNow().Add(-time.Hour)
		return md
	}
	expireRole := func(md *EntityDescriptor) *EntityDescriptor {
		past := TimeNow().Add(-time.Hour)
		md.ValidUntil = TimeNow().Add(time.Hour)
		md.SPSSODescriptors[0].ValidUntil = &past
		return md
	}
	unexpired := func(md *EntityDescriptor) *EntityDescriptor {
		future := TimeNow().Add(time.Hour)
		md.ValidUntil = future
		md.SPSSODescriptors[0].ValidUntil = &future
		return md
	}

	operations := map[string]func(t *testing.T, test *sloTest) error{
		"AuthnRequest": func(t *testing.T, test *sloTest) error {
			u, err := test.SP.MakeRedirectAuthenticationRequest("relay")
			assert.NilError(t, err)
			req, err := NewIdpAuthnRequest(&test.IDP, httptest.NewRequest(http.MethodGet, u.String(), nil))
			assert.NilError(t, err)
			return req.Validate()
		},
		"IdP-initiated": func(_ *testing.T, test *sloTest) error {
			r := httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/idp-initiated", nil)
			_, err := test.IDP.NewIdpInitiatedRequest(r, test.SP.MetadataURL.String(), "")
			return err
		},
		"LogoutRequest": func(t *testing.T, test *sloTest) error {
			req, err := NewIdpLogoutRequest(&test.IDP, test.redirectRequest(t, test.logoutRequest()))
			assert.NilError(t, err)
			return req.Validate()
		},
	}

	for name, operation := range operations {
		t.Run(name, func(t *testing.T) {
			t.Run("default accepts expired metadata", func(t *testing.T) {
				test := newSLOTest(t)
				test.spMetadata = func(md *EntityDescriptor) *EntityDescriptor { return expireRole(expireEntity(md)) }
				assert.NilError(t, operation(t, test))
			})

			for kind, expire := range map[string]func(*EntityDescriptor) *EntityDescriptor{
				"EntityDescriptor": expireEntity,
				"SPSSODescriptor":  expireRole,
			} {
				t.Run("expired "+kind+" refused", func(t *testing.T) {
					test := newSLOTest(t)
					test.IDP.RejectExpiredSPMetadata = true
					test.spMetadata = expire
					err := operation(t, test)
					assert.Assert(t, err != nil)
					assert.Check(t, errors.Is(err, ErrExpired), "%v", err)
				})
			}

			t.Run("unexpired accepted", func(t *testing.T) {
				test := newSLOTest(t)
				test.IDP.RejectExpiredSPMetadata = true
				test.spMetadata = unexpired
				assert.NilError(t, operation(t, test))
			})
		})
	}
}

// A ServiceProviderProvider that returns no metadata and no error is
// treated as not knowing the service provider, not as a nil dereference.
func TestNewIdpInitiatedRequestNilMetadata(t *testing.T) {
	test := idpcovNewTest(t)
	test.IDP.ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(*http.Request, string) (*EntityDescriptor, error) { return nil, nil },
	}
	r := httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/idp-initiated", nil)
	_, err := test.IDP.NewIdpInitiatedRequest(r, test.SP.MetadataURL.String(), "")
	checkOnlyKind(t, err, ErrUnknownServiceProvider)
}
