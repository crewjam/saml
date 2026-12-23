package pending_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/x/samlsp"
	"github.com/crewjam/saml/x/samlsp/pending"
)

// TestOtherSP checks that a login started at one SP cannot be finished at
// another whose Tracker has the same key, as the tenants of one server may.
//
// Acme's SP asks its IdP for a second factor. Mallory, who administers
// another tenant and has the password of an Acme user but not the second
// factor, starts a login at Mallory's own SP, which asks for none, and whose
// IdP metadata claims the entity ID of Acme's IdP. Acme's IdP answers an
// unsigned request that names Acme's SP and has the ID of that login.
func TestOtherSP(t *testing.T) {
	acmeIDP := newTenantIDP(t, "https://idp.acme.example/metadata")
	malloryIDP := newTenantIDP(t, "https://idp.acme.example/metadata")

	newSP := func(entityID string, ti *testIDP, opts ...samlsp.Option) *samlsp.Config {
		cfg, err := samlsp.New(entityID, func(context.Context) (*saml.EntityDescriptor, error) { return ti.idp.Metadata(), nil }, opts...)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	const (
		acmeID = "https://sp.example.com/acme/saml/metadata"
		acsURL = "https://sp.example.com/acme/saml/acs"
	)
	acme := newSP(acmeID, acmeIDP)
	acmeIDP.spMeta = acme.Metadata(t.Context())
	tr := newTracker(t, acme)
	mfa := samlsp.WithAuthnContext(saml.AuthnContextComparisonExact, saml.AuthnContextMobileTwoFactorContract)

	// answer is what Acme's IdP answers, after the password alone, to a
	// request to Acme's SP with the ID id.
	answer := func(id string) url.Values {
		t.Helper()
		msg, err := acme.AuthnRequest(t.Context(), "state", samlsp.WithAuthnRequest(func(req *saml.AuthnRequest) error {
			req.ID = id
			return nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		acmeIDP.idp.ServeSSO(w, httptest.NewRequest(http.MethodGet, msg.RedirectURL().String(), nil))
		return formValues(w.Body.String())
	}
	start := func(cfg *samlsp.Config, tr *pending.Tracker, opts ...samlsp.AuthnOption) (*samlsp.Message, *httptest.ResponseRecorder) {
		t.Helper()
		msg, err := cfg.AuthnRequest(t.Context(), "state", opts...)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		if err := tr.Remember(w, msg, ""); err != nil {
			t.Fatal(err)
		}
		return msg, w
	}

	// The control: a login started at Acme is refused without the second
	// factor. A second Tracker, made as each request may make one, finds it.
	msg, w := start(acme, tr, mfa)
	r := acsRequest(answer(msg.ID), w)
	login, err := newTracker(t, newSP(acmeID, acmeIDP)).Find(httptest.NewRecorder(), r)
	if err != nil {
		t.Fatalf("Find by another Tracker of the same SP: %v", err)
	}
	if _, err := acme.ParseResponse(t.Context(), r, login.ResponseOption()); !errors.Is(err, saml.ErrAuthnContextMismatch) {
		t.Fatalf("a login without the second factor: %v, want ErrAuthnContextMismatch", err)
	}

	for _, tc := range []struct {
		name string
		sp   *samlsp.Config
	}{
		{"another entity ID and ACS URL", newSP("https://sp.example.com/mallory/saml/metadata", malloryIDP)},
		{"another entity ID", newSP("https://sp.example.com/mallory/saml/metadata", malloryIDP, samlsp.WithACSURL(acsURL))},
		{"another ACS URL", newSP(acmeID, malloryIDP, samlsp.WithACSURL("https://sp.example.com/mallory/saml/acs"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			own := newTracker(t, tc.sp)
			msg, w := start(tc.sp, own)
			r := acsRequest(answer(msg.ID), w)
			rec := httptest.NewRecorder()
			login, err := tr.Find(rec, r)
			if err == nil {
				a, err := acme.ParseResponse(t.Context(), r, login.ResponseOption())
				t.Fatalf("Acme found the login of another SP; ParseResponse = %+v, %v", a, err)
			}
			if !errors.Is(err, pending.ErrInvalid) {
				t.Errorf("err = %v, want ErrInvalid", err)
			}
			// The login is still in progress at its own SP.
			if cs := rec.Result().Cookies(); len(cs) != 0 {
				t.Errorf("Find set %v", cs)
			}
			if login, err := own.Find(httptest.NewRecorder(), r); err != nil || login.ID != msg.ID {
				t.Errorf("Find by the SP that remembered it: %+v, %v", login, err)
			}
		})
	}
}
