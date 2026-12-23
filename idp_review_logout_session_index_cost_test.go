package saml

import (
	"strconv"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// MatchesSession is asked about every session a SessionProvider stores,
// and the number of SessionIndexes in a LogoutRequest is up to the service
// provider that sends it: an HTTP-Redirect message of about 4 kB inflates
// to just under 1 MiB holding 34,000 of them. Each call used to make its
// own copy of that list, so one such request about a user with 1,000
// sessions cost the IdP more than 1 GiB of allocations. A call must
// allocate nothing.
func TestIdpLogoutRequestMatchesSessionDoesNotCopySessionIndexes(t *testing.T) {
	indexes := make([]SessionIndex, 34000)
	for i := range indexes {
		indexes[i].Value = "index-" + strconv.Itoa(i)
	}
	named := &IdpLogoutRequest{Request: LogoutRequest{NameID: &NameID{Value: "alice"}}}
	named.Request.setSessionIndexes(indexes)

	// Only a request assembled in code can lack the first SessionIndex
	// while still having additional ones.
	restOnly := &IdpLogoutRequest{Request: LogoutRequest{
		NameID:                   &NameID{Value: "alice"},
		AdditionalSessionIndexes: indexes[1:],
	}}

	for _, tc := range []struct {
		name    string
		req     *IdpLogoutRequest
		session Session
		matches bool
	}{
		{"first SessionIndex", named, Session{NameID: "alice", Index: "index-0"}, true},
		{"second SessionIndex", named, Session{NameID: "alice", Index: "index-1"}, true},
		{"last SessionIndex", named, Session{NameID: "alice", Index: "index-33999"}, true},
		{"SessionIndex not named", named, Session{NameID: "alice", Index: "other"}, false},
		{"session without an Index", named, Session{NameID: "alice"}, false},
		{"another NameID", named, Session{NameID: "bob", Index: "index-0"}, false},
		{"no first SessionIndex, named", restOnly, Session{NameID: "alice", Index: "index-33999"}, true},
		{"no first SessionIndex, not named", restOnly, Session{NameID: "alice", Index: "index-0"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Check(t, is.Equal(tc.matches, tc.req.MatchesSession(&tc.session)))
			allocations := testing.AllocsPerRun(10, func() { tc.req.MatchesSession(&tc.session) })
			assert.Check(t, is.Equal(0.0, allocations))
		})
	}
}
