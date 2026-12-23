package samlidp

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	dsig "github.com/russellhaering/goxmldsig"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/crewjam/saml"
)

// A session that expired stays in the Store for expiredSessionRetention, for
// single logout to reach the service providers it was used for. /logout
// finds it by its cookie only, so the browser has to keep that as long.
func TestLogoutReachesServiceProvidersOfExpiredSession(t *testing.T) {
	everySP := map[string]int{"sp.example.com": 1, "sp2.example.com": 1}
	for _, tc := range []struct {
		name     string
		elapsed  time.Duration // since the login
		loggedIn bool          // whether the session still logs the user in
		page     string        // what /logout answers
		received map[string]int
	}{
		{
			name:     "before the session expires",
			elapsed:  sessionMaxAge - time.Minute,
			loggedIn: true,
			page:     "You have been logged out",
			received: everySP,
		},
		{
			name:     "after the session expired",
			elapsed:  sessionMaxAge + time.Minute,
			page:     "You have been logged out",
			received: everySP,
		},
		{
			name:     "just before the expired session is deleted",
			elapsed:  sessionMaxAge + expiredSessionRetention - time.Minute,
			page:     "You have been logged out",
			received: everySP,
		},
		{
			name:     "when the expired session is due to be deleted",
			elapsed:  sessionMaxAge + expiredSessionRetention,
			page:     "You are not logged in",
			received: map[string]int{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pt := newPropagationServerTest(t)
			start := saml.TimeNow()
			setClock := func(now time.Time) {
				clock := dsig.NewFakeClockAt(now)
				pt.Server.IDP.Clock = clock
				pt.SP.Clock = clock
				pt.sp2.Clock = clock
			}
			setClock(start)

			session, cookie := pt.login(t, "alice", "alice@example.com")
			pt.cookies[cookie.Name] = cookie
			pt.sso(t, &pt.SP)
			pt.sso(t, &pt.sp2)

			setClock(start.Add(tc.elapsed))
			// Unlike serve, which holds on to every cookie, a browser
			// forgets one as soon as its Max-Age is over.
			assert.Assert(t, cookie.MaxAge > 0)
			if time.Duration(cookie.MaxAge)*time.Second <= tc.elapsed {
				delete(pt.cookies, cookie.Name)
			}

			u, err := pt.SP.MakeRedirectAuthenticationRequest("")
			assert.NilError(t, err)
			w := pt.serve(httptest.NewRequest(http.MethodGet, u.String(), nil))
			assert.Assert(t, is.Equal(http.StatusOK, w.Code))
			if tc.loggedIn {
				assert.Check(t, is.Contains(w.Body.String(), `name="SAMLResponse"`))
			} else {
				assert.Check(t, is.Contains(w.Body.String(), `type="password"`))
			}

			w = pt.run(t, pt.serve(httptest.NewRequest(http.MethodGet, "https://idp.example.com/logout", nil)))
			assert.Check(t, is.Equal(http.StatusOK, w.Code))
			assert.Check(t, is.Contains(w.Body.String(), tc.page))
			assert.Check(t, is.DeepEqual(tc.received, pt.received))
			if len(tc.received) > 0 {
				assert.Check(t, !pt.sessionExists(t, session.ID))
				_, hasCookie := pt.cookies[cookie.Name]
				assert.Check(t, !hasCookie, "the session cookie is expired")
			}
		})
	}
}
