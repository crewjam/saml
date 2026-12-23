package idppending_test

import (
	"errors"
	"testing"

	dsig "github.com/russellhaering/goxmldsig"

	"github.com/crewjam/saml/x/samlidp"
	"github.com/crewjam/saml/x/samlidp/idppending"
)

// TestOtherIDP checks that two IdPs whose Trackers have the same key, as
// the tenants of one server may, do not answer each other's requests: a
// request was accepted by the ParseAuthnRequest of the IdP that remembered
// it, and by no other. Asking the wrong IdP for a request, or remembering
// one there, must leave the request waiting for the right one.
func TestOtherIDP(t *testing.T) {
	tr := newTracker(t, newConfig(t, t0), idppending.WithSlots(2))
	key, cert := keyPair(t, t0)
	otherConfig, err := samlidp.New("https://idp.example.com/other/saml/metadata", samlidp.StaticServiceProviders(spMetadata()),
		samlidp.WithSigningKey(key, cert), samlidp.WithClock(dsig.NewFakeClockAt(t0)))
	if err != nil {
		t.Fatal(err)
	}
	other := newTracker(t, otherConfig, idppending.WithSlots(2))

	b := newBrowser()
	handle := b.remember(t, other, simpleRequest("id-other", "s"))
	if _, err := tr.Peek(b.request(), handle); !errors.Is(err, idppending.ErrNotFound) {
		t.Errorf("Peek of another IdP's request: %v, want ErrNotFound", err)
	}
	if _, err := b.take(tr, handle); !errors.Is(err, idppending.ErrNotFound) {
		t.Errorf("Take of another IdP's request: %v, want ErrNotFound", err)
	}
	if len(b.cookies) != 1 {
		t.Errorf("Take cleared another IdP's request: cookies %v", b.cookies)
	}

	// A slot that holds the other IdP's request is not free: with two
	// slots, this IdP's request must go in the remaining one.
	own := b.remember(t, tr, simpleRequest("id-own", "s"))
	if len(b.cookies) != 2 {
		t.Fatalf("Remember replaced another IdP's request: cookies %v", b.cookies)
	}
	if _, err := b.take(other, own); !errors.Is(err, idppending.ErrNotFound) {
		t.Errorf("Take by another IdP of this one's request: %v, want ErrNotFound", err)
	}

	for _, tc := range []struct {
		name   string
		tr     *idppending.Tracker
		handle string
		id     string
	}{
		{"the other IdP's request", other, handle, "id-other"},
		{"this IdP's request", tr, own, "id-own"},
	} {
		if got, err := b.take(tc.tr, tc.handle); err != nil || got.ID != tc.id {
			t.Errorf("Take of %s by the IdP that remembered it: %v, %v", tc.name, got, err)
		}
	}
}
