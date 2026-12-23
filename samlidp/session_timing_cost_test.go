package samlidp

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// loginRounds posts user and password to the login endpoint of test.Server.
// It returns the number of bcrypt rounds the attempt cost, counting 2^cost
// for every comparison that bcrypt did the work for, and whether the login
// succeeded.
func loginRounds(t *testing.T, test *ServerTest, user, password string) (rounds int, ok bool) {
	orig := compareHashAndPassword
	compareHashAndPassword = func(hash, password []byte) error {
		err := orig(hash, password)
		if err == nil || errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			cost, costErr := bcrypt.Cost(hash)
			assert.NilError(t, costErr)
			rounds += 1 << cost
		}
		return err
	}
	defer func() { compareHashAndPassword = orig }()

	form := url.Values{"user": {user}, "password": {password}}
	r := httptest.NewRequest(http.MethodPost, "https://idp.example.com/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	test.Server.ServeHTTP(w, r)
	return rounds, w.Header().Get("Set-Cookie") != ""
}

// hashAtCost returns a bcrypt hash of the password "hunter2" with the given
// cost.
func hashAtCost(t *testing.T, cost int) []byte {
	hash, err := bcrypt.GenerateFromPassword([]byte("hunter2"), cost)
	assert.NilError(t, err)
	return hash
}

// TestLoginWorkDoesNotDependOnHashCost checks that a login attempt costs the
// same bcrypt work for a name that does not exist as for users whose stored
// hash has a cost other than bcrypt.DefaultCost, or cannot be compared with
// at all, so that response timing does not reveal which usernames are valid.
func TestLoginWorkDoesNotDependOnHashCost(t *testing.T) {
	const highest = bcrypt.DefaultCost + 1

	// The cost of this hash can be read with bcrypt.Cost, but its salt is
	// not valid, so bcrypt.CompareHashAndPassword gives up before hashing.
	badSalt := append([]byte("$2a$04$!"), hashAtCost(t, bcrypt.MinCost)[len("$2a$04$!"):]...)

	// The users go straight into the Store, so the server can only learn
	// of their hashes by reading it.
	test := NewServerTest(t)
	for name, hash := range map[string][]byte{
		"weak":    hashAtCost(t, bcrypt.MinCost),
		"default": hashAtCost(t, bcrypt.DefaultCost),
		"strong":  hashAtCost(t, highest),
		"badsalt": badSalt,
		"nohash":  nil,
	} {
		assert.NilError(t, test.Store.Put("/users/"+name, User{Name: name, HashedPassword: hash}))
	}

	// The unknown user comes first: the first attempt must already take
	// the work of the costliest stored hash.
	for _, tc := range []struct {
		user, password string
		wantOK         bool
	}{
		{user: "ghost", password: "wrong"},
		{user: "ghost", password: "hunter2"},
		{user: "weak", password: "wrong"},
		{user: "weak", password: "hunter2", wantOK: true},
		{user: "default", password: "wrong"},
		{user: "default", password: "hunter2", wantOK: true},
		{user: "strong", password: "wrong"},
		{user: "strong", password: "hunter2", wantOK: true},
		{user: "badsalt", password: "wrong"},
		{user: "badsalt", password: "hunter2"},
		{user: "nohash", password: "wrong"},
	} {
		t.Run(tc.user+"/"+tc.password, func(t *testing.T) {
			rounds, ok := loginRounds(t, test, tc.user, tc.password)
			assert.Check(t, is.Equal(1<<highest, rounds))
			assert.Check(t, is.Equal(tc.wantOK, ok))
		})
	}
}

// TestPutUserRaisesLoginCost checks that once the server has read the users
// from its Store, a hash of a higher cost stored with PUT /users/:id makes
// every login attempt take the work of that cost, before its user has tried
// to log in.
func TestPutUserRaisesLoginCost(t *testing.T) {
	const highest = bcrypt.DefaultCost + 1

	test := NewServerTest(t)
	rounds, _ := loginRounds(t, test, "ghost", "wrong")
	assert.Check(t, is.Equal(1<<bcrypt.DefaultCost, rounds))

	body, err := json.Marshal(map[string][]byte{"hashed_password": hashAtCost(t, highest)})
	assert.NilError(t, err)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPut, "https://idp.example.com/users/strong", bytes.NewReader(body))
	test.Server.ServeHTTP(w, r)
	assert.Assert(t, is.Equal(http.StatusNoContent, w.Code))

	rounds, _ = loginRounds(t, test, "ghost", "wrong")
	assert.Check(t, is.Equal(1<<highest, rounds))
}
