package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/x/samlsp"
	"github.com/crewjam/saml/x/samlsp/slo"
)

// newLogoutWorld starts the example IdP and three service providers, and
// logs alice in to each of them, in the order of sps, in the browser b.
func newLogoutWorld(t *testing.T) (sps []*testSP, b *browser) {
	t.Helper()
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	key, cert, err := newKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sps = make([]*testSP, 3)
	entityIDs := make([]string, len(sps))
	for i := range sps {
		// The library's default client does not connect to loopback, where the IdP listens.
		sps[i] = newTestSP(t, samlsp.RemoteMetadata(server.URL+"/metadata", samlsp.WithMetadataSigners(cert), samlsp.WithHTTPClient(server.Client()),
			samlsp.WithIdentityProviderEntityID(server.URL+"/metadata")))
		entityIDs[i] = sps[i].config.EntityID()
	}
	idp, err := newIdentityProvider(server.URL, key, cert, newRemoteServiceProviders(entityIDs, nil), exampleUsers())
	if err != nil {
		t.Fatal(err)
	}
	mux.Handle("/", idp.handler())

	b = newBrowser(t)
	b.logIn(server.URL, b.get(sps[0].server.URL+"/login"), "alice", "hunter2")
	for _, sp := range sps {
		if p := b.get(sp.server.URL + "/login"); p.body != "hello alice" {
			t.Fatalf("login at %s: %s", sp.server.URL, p.body)
		}
	}
	return sps, b
}

// step makes one GET request to target and does not follow a redirect. It
// sends the cookies of jar, or none if jar is nil, and returns the status
// of the answer and the URL it redirects to, empty if there is none.
func step(t *testing.T, jar http.CookieJar, target string) (int, *url.URL) {
	t.Helper()
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := http.NewRequest(http.MethodGet, target, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	location, err := resp.Location()
	if err != nil {
		location = &url.URL{}
	}
	return resp.StatusCode, location
}

// Each LogoutRequest of a single logout names the user as one SP knows
// them. The IdP hands them to the browser being logged out and to nobody
// else: an SP that sends a LogoutResponse from its own server has none of
// that browser's cookies, and is not given the next SP's LogoutRequest.
func TestLogoutGoesOnOnlyInTheBrowser(t *testing.T) {
	t.Run("LogoutResponse", func(t *testing.T) {
		sps, b := newLogoutWorld(t)
		first, second, third := sps[0], sps[1], sps[2]

		// alice logs out at the first SP. Her browser carries its
		// LogoutRequest to the IdP, then the IdP's to the second SP,
		// which answers by redirecting back to the IdP.
		_, toIDP := step(t, b.client.Jar, first.server.URL+"/logout")
		_, toSecond := step(t, b.client.Jar, toIDP.String())
		if toSecond.Host != mustHost(t, second.server.URL) {
			t.Fatalf("the IdP sent the browser to %q", toSecond.Host)
		}
		_, answer := step(t, b.client.Jar, toSecond.String())

		// The second SP has the RelayState, but not the browser's cookies.
		status, next := step(t, nil, answer.String())
		if status != http.StatusBadRequest || next.Query().Has("SAMLRequest") {
			t.Errorf("a LogoutResponse sent without the browser got status %d and was sent on to %q", status, next.Host)
		}

		// The same answer, brought by the browser, still continues the logout.
		status, next = step(t, b.client.Jar, answer.String())
		if status != http.StatusFound || next.Host != mustHost(t, third.server.URL) || !next.Query().Has("SAMLRequest") {
			t.Fatalf("the LogoutResponse brought by the browser got status %d and was sent on to %q", status, next.Host)
		}
		if p := b.get(next.String()); p.body != "logged out" || p.url.Host != mustHost(t, first.server.URL) {
			t.Fatalf("the logout ended at %s: %s", p.url, p.body)
		}
		for i, sp := range sps {
			if sp.loggedIn() != nil {
				t.Errorf("alice is still logged in to SP %d", i+1)
			}
		}
	})
}

// An SP that answers PartialLogout has logged the user out, but not of
// every session. The IdP still visits the SPs after it, and tells the SP
// that started the logout that it was partial.
func TestPartialLogoutGoesOn(t *testing.T) {
	for _, partial := range []int{1, 2} { // one with an SP after it, and the last one
		sps, b := newLogoutWorld(t)
		sps[partial].logoutStatus = saml.StatusPartialLogout

		p := b.get(sps[0].server.URL + "/logout")
		if p.url.Host != mustHost(t, sps[0].server.URL) {
			t.Errorf("SP %d partial: the logout ended at %s: %s", partial+1, p.url, p.body)
		}
		if err := sps[0].logoutErr; !errors.Is(err, slo.ErrPartialLogout) {
			t.Errorf("SP %d partial: the IdP answered with %v, want ErrPartialLogout", partial+1, err)
		}
		for i, sp := range sps {
			if sp.loggedIn() != nil {
				t.Errorf("SP %d partial: alice is still logged in to SP %d", partial+1, i+1)
			}
		}
	}
}
