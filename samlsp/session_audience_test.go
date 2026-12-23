package samlsp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	dsig "github.com/russellhaering/goxmldsig"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
	"gotest.tools/v3/golden"

	"github.com/crewjam/saml"
)

// An application that serves several IdPs from one host has one Middleware
// for each, with the same URL and key. The session that one of them issues,
// on the word of its IdP, and the requests it tracks are not accepted by
// another that is another service provider or trusts another IdP.
func TestSessionIsAcceptedOnlyByTheMiddlewareItWasIssuedFor(t *testing.T) {
	idp, err := ParseMetadata(golden.Get(t, "idp_metadata.xml"))
	assert.NilError(t, err)
	otherIDP := *idp
	otherIDP.EntityID = "https://idp.other.example/metadata"

	options := func() Options {
		return Options{
			URL:         mustParseURL("https://sp.example.com/"),
			Key:         covRSAKey(t),
			Certificate: mustParseCertificate(golden.Get(t, "cert.pem")),
			IDPMetadata: idp,
			Clock:       dsig.NewFakeClockAt(time.Date(2015, 12, 1, 1, 57, 9, 0, time.UTC)),
		}
	}

	for _, tc := range []struct {
		name     string
		change   func(*Options)
		accepted bool
	}{
		{"same service provider and IdP", func(*Options) {}, true},
		{"same, with its own paths and cookie domain", func(o *Options) {
			o.AcsPath = "other/saml/acs"
			o.SloPath = "other/saml/slo"
			o.CookieDomain = "example.com"
		}, true},
		{"another IdP", func(o *Options) { o.IDPMetadata = &otherIDP }, false},
		{"another IdP and its own paths", func(o *Options) {
			o.IDPMetadata = &otherIDP
			o.MetadataPath = "other/saml/metadata"
			o.AcsPath = "other/saml/acs"
			o.SloPath = "other/saml/slo"
		}, false},
		{"no IdP yet", func(o *Options) { o.IDPMetadata = nil }, false},
		{"another entity ID", func(o *Options) { o.EntityID = "https://sp.example.com/other" }, false},
		{"another metadata URL", func(o *Options) { o.MetadataPath = "other/saml/metadata" }, false},
		{"entity IDs that run together the same", func(o *Options) {
			o.EntityID = `https://sp.example.com/saml/metadata" "https://idp.testshib.org`
			o.IDPMetadata = &saml.EntityDescriptor{EntityID: "/idp/shibboleth"}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuer, err := New(options())
			assert.NilError(t, err)
			opts := options()
			tc.change(&opts)
			other, err := New(opts)
			assert.NilError(t, err)

			login := httptest.NewRecorder()
			err = issuer.Session.CreateSession(login, httptest.NewRequest(http.MethodPost, "https://sp.example.com/saml/acs", nil),
				&saml.Assertion{Subject: &saml.Subject{NameID: &saml.NameID{Value: "ceo@other.example"}}})
			assert.NilError(t, err)
			r := httptest.NewRequest(http.MethodGet, "https://sp.example.com/files", nil)
			for _, cookie := range login.Result().Cookies() {
				if cookie.Value != "" { // not the one that expires a legacy cookie
					r.AddCookie(cookie)
				}
			}

			_, err = other.Session.GetSession(r)
			if tc.accepted {
				assert.Check(t, err)
			} else {
				assert.Check(t, errors.Is(err, ErrNoSession), "err=%v", err)
				assert.Check(t, errors.Is(err, jwt.ErrTokenInvalidAudience), "err=%v", err)
			}
			served := false
			other.OnError = func(http.ResponseWriter, *http.Request, error) {}
			other.RequireAccount(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				served = true
			})).ServeHTTP(httptest.NewRecorder(), r)
			assert.Check(t, is.Equal(tc.accepted, served))

			start := httptest.NewRecorder()
			index, err := issuer.RequestTracker.TrackRequest(start, httptest.NewRequest(http.MethodGet, "https://sp.example.com/files", nil), "id-1")
			assert.NilError(t, err)
			r = httptest.NewRequest(http.MethodPost, "https://sp.example.com/saml/acs", nil)
			for _, cookie := range start.Result().Cookies() {
				r.AddCookie(cookie)
			}
			_, err = other.RequestTracker.GetTrackedRequest(r, index)
			if tc.accepted {
				assert.Check(t, err)
			} else {
				assert.Check(t, errors.Is(err, jwt.ErrTokenInvalidAudience), "err=%v", err)
			}
		})
	}
}
