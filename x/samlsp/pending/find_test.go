package pending_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	dsig "github.com/russellhaering/goxmldsig"

	"github.com/crewjam/saml/x/samlsp"
	"github.com/crewjam/saml/x/samlsp/pending"
)

// TestFindForget checks that a junk Response posted with the user's
// RelayState does not cancel the login in progress when the ACS uses Find,
// and clears the slot with Forget only once the real Response is accepted.
func TestFindForget(t *testing.T) {
	cfg, ti := newConfig(t)
	tr := newTracker(t, cfg)
	msg, w := remember(t, cfg, tr, "state-1", "/next")
	browser := jar{}
	browser.set(w)

	// A site that knows the RelayState makes the browser post junk.
	junk := browser.request("state-1")
	login, err := tr.Find(httptest.NewRecorder(), junk)
	if err != nil || login.ID != msg.ID || login.Data != "/next" {
		t.Fatalf("Find = %+v, %v; want ID %q", login, err, msg.ID)
	}
	if _, err := cfg.ParseResponse(t.Context(), junk, samlsp.WithRequestID(login.ID)); err == nil {
		t.Fatal("the junk Response was accepted")
	}

	// The real Response then arrives, and the login is still in progress.
	idpW := httptest.NewRecorder()
	ti.idp.ServeSSO(idpW, httptest.NewRequest(http.MethodGet, msg.RedirectURL().String(), nil))
	form := formValues(idpW.Body.String())
	r := acsRequest(form, w)
	login, err = tr.Find(httptest.NewRecorder(), r)
	if err != nil {
		t.Fatalf("Find after the junk Response: %v", err)
	}
	if _, err := cfg.ParseResponse(t.Context(), r, samlsp.WithRequestID(login.ID)); err != nil {
		t.Fatal(err)
	}
	acsW := httptest.NewRecorder()
	tr.Forget(acsW, login)
	cleared := onlyCookie(t, acsW)
	if cleared.MaxAge >= 0 || cleared.Value != "" || cleared.Path != "/saml/acs" || cleared.Name != onlyCookie(t, w).Name {
		t.Errorf("Forget did not clear the slot: %+v", cleared)
	}
	browser.set(acsW)
	if _, err := tr.Find(httptest.NewRecorder(), browser.request("state-1")); !errors.Is(err, pending.ErrNotFound) {
		t.Errorf("Find after Forget: err = %v, want ErrNotFound", err)
	}

	// Forget of nil does nothing.
	w = httptest.NewRecorder()
	tr.Forget(w, nil)
	if len(w.Result().Cookies()) != 0 {
		t.Error("Forget(nil) set a cookie")
	}
}

// TestFindErrors checks the errors of Find.
func TestFindErrors(t *testing.T) {
	cfg, _ := newConfig(t)
	tr := newTracker(t, cfg)
	r := acsRequest(url.Values{"RelayState": {"s"}}, httptest.NewRecorder())
	if _, err := tr.Find(httptest.NewRecorder(), r); !errors.Is(err, pending.ErrNotFound) {
		t.Errorf("no cookie: err = %v, want ErrNotFound", err)
	}
	browser := jar{slotName(t, cfg, tr, "s"): {Name: slotName(t, cfg, tr, "s"), Value: "x.y"}} //nolint:gosec // G124: a request cookie carries no attributes
	if _, err := tr.Find(httptest.NewRecorder(), browser.request("s")); !errors.Is(err, pending.ErrInvalid) {
		t.Errorf("invalid cookie: err = %v, want ErrInvalid", err)
	}
}

// TestFindSparesInvalid checks that Find clears no invalid cookie, which
// another SP may have set: neither one in another slot, nor one of the
// name of the login it finds, whose slot it would clear with it.
func TestFindSparesInvalid(t *testing.T) {
	cfg, _ := newConfig(t)
	tr := newTracker(t, cfg)
	msg, w := remember(t, cfg, tr, "live", "")
	own := onlyCookie(t, w)
	r := acsRequest(url.Values{"RelayState": {"live"}}, w)
	// A tossed cookie of the same name, and an invalid one in another slot.
	r.AddCookie(&http.Cookie{Name: own.Name, Value: "x.y"}) //nolint:gosec // G124: a request cookie carries no attributes
	other := pending.DefaultCookiePrefix + "63"
	if other == own.Name {
		other = pending.DefaultCookiePrefix + "62"
	}
	r.AddCookie(&http.Cookie{Name: other, Value: "x.y"}) //nolint:gosec // G124: a request cookie carries no attributes

	rec := httptest.NewRecorder()
	login, err := tr.Find(rec, r)
	if err != nil || login.ID != msg.ID {
		t.Fatalf("Find = %+v, %v; want ID %q", login, err, msg.ID)
	}
	if cs := rec.Result().Cookies(); len(cs) != 0 {
		t.Errorf("Find set %v", cs)
	}
}

// TestFindSparesOtherCookies checks that Find, given a junk Response,
// clears only an expired login that is alone in its slot: not the cookie
// that another SP of the host made with another key, and not a slot of
// which the browser sends two cookies, as one of them may be a login in
// progress.
func TestFindSparesOtherCookies(t *testing.T) {
	cfg, _ := newConfig(t)
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	at := func(d time.Duration) *pending.Tracker {
		return newTracker(t, cfg, pending.WithClock(dsig.NewFakeClockAt(start.Add(d))))
	}
	tr := at(pending.DefaultMaxAge)
	otherSP, err := pending.New(cfg, []byte("another key that is 32 bytes lon"))
	if err != nil {
		t.Fatal(err)
	}
	// One RelayState, so that the three cookies share a slot and a name.
	_, w := remember(t, cfg, tr, "s", "")
	live := onlyCookie(t, w)
	_, w = remember(t, cfg, otherSP, "s", "")
	other := onlyCookie(t, w)
	_, w = remember(t, cfg, at(0), "s", "")
	old := onlyCookie(t, w)
	for _, tc := range []struct {
		desc    string
		cookies []*http.Cookie
		cleared int
	}{
		{"an expired login", []*http.Cookie{old}, 1},
		{"the cookie of another SP", []*http.Cookie{other}, 0},
		{"a login in progress and the cookie of another SP", []*http.Cookie{live, other}, 0},
		{"a login in progress and an expired one", []*http.Cookie{live, old}, 0},
		{"an expired login and one in progress", []*http.Cookie{old, live}, 0},
		{"an expired login and the cookie of another SP", []*http.Cookie{old, other}, 0},
	} {
		r := acsRequest(url.Values{"RelayState": {"junk"}}, httptest.NewRecorder())
		for _, c := range tc.cookies {
			r.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		if _, err := tr.Find(rec, r); err == nil {
			t.Errorf("%s: Find found a login for a junk RelayState", tc.desc)
		}
		if cs := rec.Result().Cookies(); len(cs) != tc.cleared {
			t.Errorf("%s: Find cleared %v, want %d cookies", tc.desc, cs, tc.cleared)
		}
	}
}
