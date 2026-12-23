package samlsp

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/crewjam/saml"
)

// noNameIDSessionCodec is the SessionCodec of an application whose sessions
// do not implement SessionWithNameID.
type noNameIDSessionCodec struct{}

func (noNameIDSessionCodec) New(*saml.Assertion) (Session, error) { return sessionWithoutNameID{}, nil }
func (noNameIDSessionCodec) Encode(Session) (string, error)       { return "session-id", nil }
func (noNameIDSessionCodec) Decode(string) (Session, error)       { return sessionWithoutNameID{}, nil }

// A LogoutRequest that the IdP sends through the browser ends a session
// whose type has no NameID only if it is about the user who logged in, as
// for other sessions (TestServeSLOFrontChannelKeepsSessionOfAnotherPrincipal).
// The request made by logoutRequest is about alice@example.com.
func TestServeSLOFrontChannelSessionWithoutNameID(t *testing.T) {
	assertion := func(nameID string, indexes ...string) *saml.Assertion {
		a := &saml.Assertion{Subject: &saml.Subject{NameID: &saml.NameID{Value: nameID}}}
		for _, index := range indexes {
			a.AuthnStatements = append(a.AuthnStatements, saml.AuthnStatement{SessionIndex: index})
		}
		return a
	}
	for _, tc := range []struct {
		name      string
		assertion *saml.Assertion // nil for a session made without the Middleware
		ended     bool
	}{
		{"the user's session", assertion("alice@example.com", "index-1"), true},
		{"the user's session, one of two indexes", assertion("alice@example.com", "index-2", "index-1"), true},
		{"the user's session, without an index", assertion("alice@example.com"), true},
		{"another session of the user", assertion("alice@example.com", "index-2"), false},
		{"another user's session", assertion("bob@example.com", "index-1"), false},
		{"a session without a NameID", &saml.Assertion{}, false},
		{"no record of the user", nil, true},
	} {
		for _, binding := range []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding} {
			t.Run(tc.name+"/"+binding, func(t *testing.T) {
				app := newSOAPLogoutApp(t)
				m := app.lt.m
				provider := m.Session.(CookieSessionProvider)
				provider.Codec = noNameIDSessionCodec{}
				m.Session = provider

				cookies := []*http.Cookie{{Name: provider.Name, Value: "session-id"}} //nolint:gosec // G124: a request cookie carries no attributes
				if tc.assertion != nil {
					w := httptest.NewRecorder()
					r := httptest.NewRequest(http.MethodPost, m.ServiceProvider.AcsURL.String(), http.NoBody)
					assert.NilError(t, r.ParseForm())
					m.CreateSessionFromAssertion(w, r, tc.assertion, "/")
					cookies = slices.DeleteFunc(w.Result().Cookies(), func(c *http.Cookie) bool { return c.Value == "" })
					assert.Assert(t, is.Len(cookies, 2))
					subject := cookies[1]
					assert.Check(t, is.Equal(subject.Path, m.ServiceProvider.SloURL.Path))
					assert.Check(t, subject.HttpOnly && subject.Secure)
					assert.Check(t, is.Equal(subject.SameSite, http.SameSiteNoneMode))
				}
				req := app.lt.logoutRequest()
				saml.WithSessionIndexes("index-1")(req)
				var resp *httptest.ResponseRecorder
				if binding == saml.HTTPRedirectBinding {
					resp = app.lt.redirectToSLO(t, req.Element(), cookies...)
				} else {
					resp = app.lt.postToSLO(url.Values{"SAMLRequest": {app.lt.signedIDPMessage(t, req.Element())}}, cookies...)
				}
				deleted := map[string]bool{}
				for _, c := range resp.Result().Cookies() {
					deleted[c.Name] = c.Value == ""
				}
				assert.Check(t, is.Equal(deleted[provider.Name], tc.ended))
				assert.Check(t, is.Equal(deleted[m.logoutSubjectCookie(httptest.NewRequest(http.MethodGet, "/", http.NoBody)).Name], tc.ended && tc.assertion != nil))
			})
		}
	}
}

// The default session says whose it is, so it needs no second cookie.
func TestLogoutSubjectCookieNotSetForDefaultSession(t *testing.T) {
	app := newSOAPLogoutApp(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/saml/acs", http.NoBody)
	app.lt.m.setLogoutSubject(w, r, &saml.Assertion{})
	assert.Check(t, is.Len(w.Result().Cookies(), 0))
}
