package samlsp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/crewjam/saml"
)

// An AuthnStatement need not have a SessionIndex (saml-core §2.7.2). The
// session records the SessionIndexes that are there, and nothing, not an
// empty value, for a statement that has none.
func TestJWTSessionCodecNewWithoutSessionIndex(t *testing.T) {
	codec := covSessionCodec(t)
	for _, tc := range []struct {
		name       string
		statements []saml.AuthnStatement
		want       []string
	}{
		{"no statement", nil, nil},
		{"without SessionIndex", []saml.AuthnStatement{{}}, nil},
		{"with SessionIndex", []saml.AuthnStatement{{SessionIndex: "idx-1"}}, []string{"idx-1"}},
		{"with and without", []saml.AuthnStatement{{}, {SessionIndex: "idx-1"}, {}}, []string{"idx-1"}},
		{"several", []saml.AuthnStatement{{SessionIndex: "idx-1"}, {SessionIndex: "idx-2"}}, []string{"idx-1", "idx-2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session, err := codec.New(&saml.Assertion{
				Subject:         &saml.Subject{NameID: &saml.NameID{Value: "alice@example.com"}},
				AuthnStatements: tc.statements,
			})
			assert.NilError(t, err)
			assert.Check(t, is.DeepEqual(tc.want, session.(JWTSessionClaims).Attributes[claimNameSessionIndex]))
		})
	}
}

// namedCookie is a session cookie with a name for the kind of session in it.
type namedCookie struct {
	name string
	*http.Cookie
}

// withoutSessionIndexCookies returns session cookies of alice, none of which
// has a SessionIndex: the session JWTSessionCodec makes from an assertion
// whose AuthnStatement has none, a session with no "SessionIndex" attribute,
// and a session as JWTSessionCodec issued it when it recorded a missing
// SessionIndex as an empty value.
func withoutSessionIndexCookies(t *testing.T, lt *logoutTest) []namedCookie {
	t.Helper()
	codec := lt.m.Session.(CookieSessionProvider).Codec
	session, err := codec.New(&saml.Assertion{
		Subject:         &saml.Subject{NameID: &saml.NameID{Value: "alice@example.com"}},
		AuthnStatements: []saml.AuthnStatement{{}},
	})
	assert.NilError(t, err)
	fromAssertion := lt.sessionCookie(t) //nolint:gosec // G124: a request cookie carries no attributes
	fromAssertion.Value, err = codec.Encode(session)
	assert.NilError(t, err)
	return []namedCookie{
		{"from an assertion", fromAssertion},
		{"no attribute", lt.sessionCookie(t)},
		{"empty value", lt.sessionCookie(t, "")},
	}
}

// HandleStartLogout logs out the browser that asks. A session without a
// SessionIndex is not revoked on the server, so the sessions the user has in
// other browsers, which have no SessionIndex either, go on being accepted.
func TestHandleStartLogoutWithoutSessionIndexKeepsOtherSessions(t *testing.T) {
	for _, bindings := range [][]string{{saml.HTTPRedirectBinding}, nil} {
		lt := newLogoutTest(t, bindings...)
		cookies := withoutSessionIndexCookies(t, lt)
		for _, loggedOut := range cookies {
			req := httptest.NewRequest(http.MethodGet, "https://sp.example.com/logout", nil)
			req.AddCookie(loggedOut.Cookie)
			resp := httptest.NewRecorder()
			lt.m.HandleStartLogout(resp, req)
			assert.Check(t, is.Equal(http.StatusFound, resp.Code))
			assertSessionDeleted(t, lt, resp)

			for _, otherDevice := range cookies {
				_, err := lt.m.Session.GetSession(requestWithCookie(otherDevice.Cookie))
				assert.Check(t, err, "bindings %v: logout of the session %q ended the session %q",
					bindings, loggedOut.name, otherDevice.name)
			}
		}
	}
}

// An empty value of the "SessionIndex" attribute does not count as a
// SessionIndex. When the IdP's LogoutRequest names a SessionIndex, a session
// that has none is ended, as it cannot be told apart from the one named, and
// a session that has a different one is kept.
func TestLogoutRequestSessionWithEmptySessionIndex(t *testing.T) {
	for _, tc := range []struct {
		sessionIndexes []string
		named          bool
	}{
		{nil, true},
		{[]string{""}, true},
		{[]string{"idx-1"}, true},
		{[]string{"idx-1", ""}, true},
		{[]string{"idx-2"}, false},
		{[]string{"idx-2", ""}, false},
	} {
		lt := newLogoutTest(t, saml.HTTPRedirectBinding)
		cookie := lt.sessionCookie(t, tc.sessionIndexes...)
		logoutRequest := lt.logoutRequest()
		logoutRequest.SessionIndex = &saml.SessionIndex{Value: "idx-1"}

		r := httptest.NewRequest(http.MethodPost, "https://sp.example.com/saml/slo", nil)
		r.AddCookie(cookie)
		named, _ := lt.m.browserSessionNamedBy(r, logoutRequest)
		assert.Check(t, is.Equal(tc.named, named), "%q", tc.sessionIndexes)

		assert.NilError(t, lt.m.Session.(SessionTerminator).TerminateSessions(context.Background(), logoutRequest))
		_, err := lt.m.Session.GetSession(requestWithCookie(cookie))
		assert.Check(t, is.Equal(tc.named, errors.Is(err, ErrSessionRevoked)), "%q: %v", tc.sessionIndexes, err)
	}
}
