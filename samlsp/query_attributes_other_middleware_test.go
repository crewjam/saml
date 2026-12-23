package samlsp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/crewjam/saml"
)

// When a request goes through RequireAccount of two Middlewares, its context
// holds the session of the inner one. QueryAttributes must name to its IdP
// the user of its own Middleware's session, whatever the place of that
// Middleware in the chain, and never a user known only to another IdP.
func TestMiddlewareQueryAttributesIgnoresSessionOfOtherMiddleware(t *testing.T) {
	lt := newLogoutTest(t)
	authority := newAQTestAuthority(t, lt)

	// bob has a session at the other Middleware, which trusts another IdP.
	bob := JWTSessionClaims{NameIDFormat: string(saml.UnspecifiedNameIDFormat)}
	bob.Subject = "bob"
	other := &Middleware{Session: staticSessionProvider{session: bob}}

	var queryErr error
	query := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, queryErr = lt.m.QueryAttributes(r)
	})

	for _, tc := range []struct {
		name    string
		handler http.Handler
		login   bool // the user has a session at lt.m
	}{
		{"other Middleware inside", lt.m.RequireAccount(other.RequireAccount(query)), true},
		{"other Middleware outside", other.RequireAccount(lt.m.RequireAccount(query)), true},
		{"other Middleware only", other.RequireAccount(query), true},
		{"other Middleware only, no session of its own", other.RequireAccount(query), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authority.queries = nil
			queryErr = nil
			req := httptest.NewRequest(http.MethodGet, "https://sp.example.com/profile", nil)
			if tc.login {
				req.AddCookie(lt.loginCookie(t, aqTestNameID))
			}
			tc.handler.ServeHTTP(httptest.NewRecorder(), req)

			if !tc.login {
				assert.Check(t, errors.Is(queryErr, ErrNoSession), "%v", queryErr)
				assert.Check(t, is.Len(authority.queries, 0))
				return
			}
			assert.NilError(t, queryErr)
			assert.Assert(t, is.Len(authority.queries, 1))
			assert.Check(t, is.DeepEqual(*authority.queries[0].Subject.NameID, aqTestNameID))
		})
	}
}
