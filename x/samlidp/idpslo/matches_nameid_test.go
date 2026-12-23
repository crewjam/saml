package idpslo_test

import (
	"context"
	"testing"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/x/samlidp"
	"github.com/crewjam/saml/x/samlsp"
	"github.com/crewjam/saml/x/samlsp/slo"
)

// TestMatchesNameIDFormat checks that a LogoutRequest for a user whose
// username is somebody else's email address matches the sessions of the
// first user only: the two NameIDs have the same value in two Formats.
func TestMatchesNameIDFormat(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, worldOptions{spConfig: [2][]samlsp.Option{{samlsp.WithNameIDFormat(saml.UnspecifiedNameIDFormat)}}})
	sp1 := w.sps[0]
	login := func(format saml.NameIDFormat) (saml.SessionParticipant, *samlsp.Assertion) {
		t.Helper()
		msg, err := sp1.config.AuthnRequest(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		req, err := w.idp.ParseAuthnRequest(ctx, toIDP(t, msg))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := w.idp.Response(ctx, req, samlidp.Subject{NameID: "alice@example.com", NameIDFormat: format, AuthnInstant: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		a, err := sp1.config.ParseResponse(ctx, deliver(t, resp), samlsp.WithRequestID(msg.ID))
		if err != nil {
			t.Fatal(err)
		}
		return *resp.Participant, a
	}
	alice, _ := login(saml.EmailAddressNameIDFormat)
	mallory, malloryAtSP1 := login(saml.UnspecifiedNameIDFormat)

	// The request carries no SessionIndex, so it names every session of
	// the user at this SP.
	out, err := sp1.slo.Request(ctx, malloryAtSP1.NameID, "")
	if err != nil {
		t.Fatal(err)
	}
	req, err := w.logout.ParseRequest(ctx, toIDP(t, out))
	if err != nil {
		t.Fatal(err)
	}
	if !req.Matches(mallory) {
		t.Error("the request does not match the participant whose NameID it carries")
	}
	if req.Matches(alice) {
		t.Error("the request matches a participant whose NameID has the same value in another Format")
	}
}

// TestMatchesNameIDQualifiers checks which NameIDs Matches takes for the
// same one (saml-core §2.2.2, §8.3): the Format and the SPNameQualifier
// must agree, an omitted Format being unspecified and an omitted
// SPNameQualifier the SP that sent the request, and the NameQualifiers
// must agree where both NameIDs have one.
func TestMatchesNameIDQualifiers(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, worldOptions{})
	sp1 := w.sps[0].config.EntityID()
	persistent := string(saml.PersistentNameIDFormat)
	email := string(saml.EmailAddressNameIDFormat)
	affiliation := "https://affiliation.example.com"
	for _, tc := range []struct {
		name          string
		request, held saml.NameID
		want          bool
	}{
		{"same, unqualified", saml.NameID{Format: email, Value: "a"}, saml.NameID{Format: email, Value: "a"}, true},
		{"same, qualified", saml.NameID{Format: persistent, NameQualifier: idpEntityID, SPNameQualifier: sp1, Value: "a"}, saml.NameID{Format: persistent, NameQualifier: idpEntityID, SPNameQualifier: sp1, Value: "a"}, true},
		{"request qualified with the defaults", saml.NameID{Format: email, NameQualifier: idpEntityID, SPNameQualifier: sp1, Value: "a"}, saml.NameID{Format: email, Value: "a"}, true},
		{"participant qualified with the defaults", saml.NameID{Format: persistent, Value: "a"}, saml.NameID{Format: persistent, NameQualifier: idpEntityID, SPNameQualifier: sp1, Value: "a"}, true},
		{"omitted format is unspecified", saml.NameID{Value: "a"}, saml.NameID{Format: string(saml.UnspecifiedNameIDFormat), Value: "a"}, true},
		{"another value", saml.NameID{Format: email, Value: "b"}, saml.NameID{Format: email, Value: "a"}, false},
		{"another format", saml.NameID{Format: string(saml.UnspecifiedNameIDFormat), Value: "a"}, saml.NameID{Format: email, Value: "a"}, false},
		{"format omitted on one side only", saml.NameID{Value: "a"}, saml.NameID{Format: email, Value: "a"}, false},
		{"another NameQualifier", saml.NameID{Format: persistent, NameQualifier: "https://other.example.com", Value: "a"}, saml.NameID{Format: persistent, NameQualifier: idpEntityID, Value: "a"}, false},
		{"another SPNameQualifier", saml.NameID{Format: persistent, SPNameQualifier: affiliation, Value: "a"}, saml.NameID{Format: persistent, Value: "a"}, false},
		{"participant in an affiliation", saml.NameID{Format: persistent, Value: "a"}, saml.NameID{Format: persistent, SPNameQualifier: affiliation, Value: "a"}, false},
		{"same affiliation", saml.NameID{Format: persistent, SPNameQualifier: affiliation, Value: "a"}, saml.NameID{Format: persistent, SPNameQualifier: affiliation, Value: "a"}, true},
	} {
		out, err := w.sps[0].slo.Request(ctx, tc.request, "")
		if err != nil {
			t.Fatalf("%s: Request: %v", tc.name, err)
		}
		req, err := w.logout.ParseRequest(ctx, toIDP(t, out))
		if err != nil {
			t.Fatalf("%s: ParseRequest: %v", tc.name, err)
		}
		p := saml.SessionParticipant{ServiceProviderID: sp1, NameID: tc.held}
		if got := req.Matches(p); got != tc.want {
			t.Errorf("%s: Matches = %v", tc.name, got)
		}
	}
}

// TestMatchesSessionIndexDecides checks that a request that names a
// SessionIndex matches the session with that index whatever Format the SP
// sends the NameID in, and no other session.
func TestMatchesSessionIndexDecides(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, worldOptions{})
	sp1 := w.sps[0].config.EntityID()
	out, err := w.sps[0].slo.Request(ctx, saml.NameID{Format: string(saml.UnspecifiedNameIDFormat), Value: "a"}, "", slo.WithSessionIndex("s1"))
	if err != nil {
		t.Fatal(err)
	}
	req, err := w.logout.ParseRequest(ctx, toIDP(t, out))
	if err != nil {
		t.Fatal(err)
	}
	issued := saml.NameID{Format: string(saml.EmailAddressNameIDFormat), Value: "a"}
	for index, want := range map[string]bool{"s1": true, "s2": false, "": false} {
		if got := req.Matches(saml.SessionParticipant{ServiceProviderID: sp1, NameID: issued, SessionIndex: index}); got != want {
			t.Errorf("SessionIndex %q: Matches = %v", index, got)
		}
	}
	if req.Matches(saml.SessionParticipant{ServiceProviderID: sp1, NameID: saml.NameID{Value: "b"}, SessionIndex: "s1"}) {
		t.Error("the request matches another NameID value")
	}
}
