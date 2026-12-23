package samlsp

import (
	"crypto/rsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	dsig "github.com/russellhaering/goxmldsig"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
	"gotest.tools/v3/golden"

	"github.com/crewjam/saml"
)

// forceAuthnTestIDP serves an IdentityProvider as both its service provider
// provider and its session provider. Whatever the AuthnRequest says, it
// answers from a session that the user authenticated for at authenticatedAt,
// like an IdP that takes no notice of ForceAuthn, or one that receives the
// request after ForceAuthn was removed from it in the browser.
type forceAuthnTestIDP struct {
	sp              *saml.EntityDescriptor
	authenticatedAt time.Time
}

func (p forceAuthnTestIDP) GetServiceProvider(*http.Request, string) (*saml.EntityDescriptor, error) {
	return p.sp, nil
}

func (p forceAuthnTestIDP) GetSession(http.ResponseWriter, *http.Request, *saml.IdpAuthnRequest) *saml.Session {
	return &saml.Session{
		ID:           "session-of-alice",
		Index:        "1",
		CreateTime:   p.authenticatedAt,
		ExpireTime:   p.authenticatedAt.Add(24 * time.Hour),
		NameID:       "alice@example.com",
		NameIDFormat: string(saml.EmailAddressNameIDFormat),
	}
}

// Setting ForceAuthn is a request to the IdP, and ServeACS has to check
// that it was granted: when ForceAuthn is set, it refuses an assertion whose
// AuthnInstant (saml-core §2.7.2) is earlier than any request that is still
// tracked can have been sent.
func TestServeACSChecksForcedAuthn(t *testing.T) {
	// ../testdata/idp_cert.pem is valid at now.
	now := time.Date(2014, 1, 1, 0, 0, 0, 0, time.UTC)
	limit := DefaultTrackedRequestMaxAge + saml.MaxClockSkew
	idpKey, err := os.ReadFile("../testdata/idp_key.pem")
	assert.NilError(t, err)
	idpCert, err := os.ReadFile("../testdata/idp_cert.pem")
	assert.NilError(t, err)

	for _, tc := range []struct {
		name                 string
		forceAuthn           bool
		idpInitiated         bool
		trackedRequestMaxAge time.Duration
		authenticated        time.Duration // how long before now
		refused              bool
	}{
		{name: "not asked for", authenticated: 3 * time.Hour},
		{name: "new authentication", forceAuthn: true},
		{name: "authentication at the limit", forceAuthn: true, authenticated: limit},
		{name: "authentication past the limit", forceAuthn: true, authenticated: limit + time.Second, refused: true},
		{name: "earlier session", forceAuthn: true, authenticated: 30 * time.Minute, refused: true},
		{name: "requests tracked for longer", forceAuthn: true, trackedRequestMaxAge: time.Hour, authenticated: 30 * time.Minute},
		{name: "earlier session, requests tracked for longer", forceAuthn: true, trackedRequestMaxAge: time.Hour, authenticated: 3 * time.Hour, refused: true},
		{name: "IdP-initiated, not asked for", idpInitiated: true, authenticated: 30 * time.Minute},
		{name: "IdP-initiated, new authentication", forceAuthn: true, idpInitiated: true},
		{name: "IdP-initiated, earlier session", forceAuthn: true, idpInitiated: true, authenticated: 30 * time.Minute, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := dsig.NewFakeClockAt(now)
			idp := &saml.IdentityProvider{
				Key:         mustParsePrivateKey(idpKey),
				Certificate: mustParseCertificate(idpCert),
				MetadataURL: mustParseURL("https://idp.example.com/metadata"),
				SSOURL:      mustParseURL("https://idp.example.com/sso"),
				Clock:       clock,
			}

			m, err := New(Options{
				URL:                  mustParseURL("https://sp.example.com/"),
				Key:                  mustParsePrivateKey(golden.Get(t, "key.pem")).(*rsa.PrivateKey),
				Certificate:          mustParseCertificate(golden.Get(t, "cert.pem")),
				IDPMetadata:          idp.Metadata(),
				ForceAuthn:           tc.forceAuthn,
				AllowIDPInitiated:    tc.idpInitiated,
				TrackedRequestMaxAge: tc.trackedRequestMaxAge,
				Clock:                clock,
			})
			assert.NilError(t, err)
			var acsErr error
			m.OnError = func(w http.ResponseWriter, _ *http.Request, err error) {
				acsErr = err
				http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
			}

			users := forceAuthnTestIDP{sp: m.ServiceProvider.Metadata(), authenticatedAt: now.Add(-tc.authenticated)}
			idp.ServiceProviderProvider = users
			idp.SessionProvider = users

			// Get the Response from the IdP, and keep the cookie that
			// tracks the request it answers, if there is one.
			atIDP := httptest.NewRecorder()
			var tracked []*http.Cookie
			if tc.idpInitiated {
				idp.ServeIDPInitiated(atIDP, httptest.NewRequest(http.MethodGet, "https://idp.example.com/login", nil),
					m.ServiceProvider.MetadataURL.String(), "")
			} else {
				started := httptest.NewRecorder()
				m.RequireAccount(http.NotFoundHandler()).ServeHTTP(started,
					httptest.NewRequest(http.MethodGet, "https://sp.example.com/app", nil))
				assert.Assert(t, is.Equal(http.StatusFound, started.Code))
				tracked = started.Result().Cookies()
				idp.ServeSSO(atIDP, httptest.NewRequest(http.MethodGet, started.Header().Get("Location"), nil))
			}
			assert.Assert(t, is.Equal(http.StatusOK, atIDP.Code), atIDP.Body.String())
			form := url.Values{}
			for name, value := range simpleSignFormFields(atIDP.Body.String()) {
				form.Set(name, value)
			}
			assert.Assert(t, form.Get("SAMLResponse") != "")

			acs := httptest.NewRequest(http.MethodPost, m.ServiceProvider.AcsURL.String(), strings.NewReader(form.Encode()))
			acs.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for _, cookie := range tracked {
				acs.AddCookie(cookie)
			}
			answer := httptest.NewRecorder()
			m.ServeHTTP(answer, acs)

			sessionCookie := false
			for _, cookie := range answer.Result().Cookies() {
				if cookie.Name == defaultSessionCookieName && cookie.Value != "" {
					sessionCookie = true
				}
			}
			if !tc.refused {
				assert.NilError(t, acsErr)
				assert.Check(t, is.Equal(http.StatusFound, answer.Code))
				assert.Check(t, sessionCookie)
				return
			}
			assert.Check(t, is.ErrorIs(acsErr, ErrAuthnTooOld))
			var invalid *saml.InvalidResponseError
			assert.Check(t, errors.As(acsErr, &invalid))
			assert.Check(t, is.Equal(http.StatusForbidden, answer.Code))
			assert.Check(t, !sessionCookie)
		})
	}
}

// The limit comes from how long the RequestTracker tracks a request for,
// and a CookieRequestTracker is the only one that tells.
func TestTrackedRequestLifetime(t *testing.T) {
	for _, tc := range []struct {
		name    string
		tracker RequestTracker
		want    time.Duration
	}{
		{"cookie tracker", CookieRequestTracker{MaxAge: time.Hour}, time.Hour},
		{"pointer to a cookie tracker", &CookieRequestTracker{MaxAge: time.Hour}, time.Hour},
		{"cookie tracker without MaxAge", CookieRequestTracker{}, DefaultTrackedRequestMaxAge},
		{"another tracker", covRequestTracker{}, DefaultTrackedRequestMaxAge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := Middleware{RequestTracker: tc.tracker}
			assert.Check(t, is.Equal(tc.want, m.trackedRequestLifetime()))
		})
	}
}
