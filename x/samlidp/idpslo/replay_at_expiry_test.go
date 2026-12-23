package idpslo_test

import (
	"context"
	"errors"
	"testing"
	"time"

	dsig "github.com/russellhaering/goxmldsig"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/x/samlidp"
	"github.com/crewjam/saml/x/samlsp"
)

// expiringReplayState is a samlidp.ReplayState that does what the interface
// allows: it keeps each record until its expiry has passed by now, and no
// longer.
type expiringReplayState struct {
	now     func() time.Time
	records map[string]time.Time
}

func (s *expiringReplayState) Consume(_ context.Context, key []byte, expiresAt time.Time) error {
	now := s.now()
	if recorded, ok := s.records[string(key)]; ok && !now.After(recorded) {
		return saml.ErrAssertionReplayed
	}
	s.records[string(key)] = expiresAt
	return nil
}

// A LogoutRequest or LogoutResponse is checked against the time read when it
// arrives, and recorded only once it has been validated. If its deadline
// passes in between, the record of its first use has expired, and the
// message must be refused all the same.
func TestReplayAtExpiry(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		// deliver returns a function that hands w's IdP the same message
		// each time.
		deliver func(t *testing.T, w *world) func() error
	}{
		{"ParseRequest", func(t *testing.T, w *world) func() error {
			_, a1 := w.login(t, 0, "s1")
			out, err := w.sps[0].slo.Request(ctx, a1.NameID, "")
			if err != nil {
				t.Fatal(err)
			}
			return func() error {
				_, err := w.logout.ParseRequest(ctx, toIDP(t, out))
				return err
			}
		}},
		{"ParseResponse", func(t *testing.T, w *world) func() error {
			p2, _ := w.login(t, 1, "s1")
			toSP2, err := w.logout.Request(ctx, p2, "")
			if err != nil {
				t.Fatal(err)
			}
			sp2 := w.sps[1]
			sp2req, err := sp2.slo.ParseRequest(ctx, deliver(t, toSP2))
			if err != nil {
				t.Fatal(err)
			}
			answer, err := sp2.slo.Response(ctx, sp2req)
			if err != nil {
				t.Fatal(err)
			}
			return func() error {
				_, err := w.logout.ParseResponse(ctx, toIDP(t, answer), sp2.config.EntityID(), toSP2.ID)
				return err
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issued := time.Now().UTC().Truncate(time.Second)
			deadline := issued.Add(saml.MaxIssueDelay)
			clock := dsig.NewFakeClockAt(issued)
			setClock := func(at time.Time) { *clock = *dsig.NewFakeClockAt(at) }
			state := &expiringReplayState{now: clock.Now, records: map[string]time.Time{}}
			w := newWorld(t, worldOptions{
				idpConfig: []samlidp.Option{samlidp.WithClock(clock), samlidp.WithReplayState(state)},
				spConfig:  [2][]samlsp.Option{{samlsp.WithClock(dsig.NewFakeClockAt(issued))}, {samlsp.WithClock(dsig.NewFakeClockAt(issued))}},
			})
			message := tc.deliver(t, w)
			// deliver hands the IdP the message at arrives; the clock reads
			// recorded by the time it reaches the replay state.
			deliver := func(arrives, recorded time.Time) error {
				setClock(arrives)
				state.now = func() time.Time {
					setClock(recorded)
					return recorded
				}
				return message()
			}

			if err := deliver(issued, issued); err != nil {
				t.Fatalf("first delivery: %v", err)
			}
			if err := deliver(issued, issued); !errors.Is(err, saml.ErrAssertionReplayed) {
				t.Errorf("replayed at once: got %v", err)
			}
			// The deadline is inclusive: the record is still held at it.
			if err := deliver(deadline, deadline); !errors.Is(err, saml.ErrAssertionReplayed) {
				t.Errorf("replayed at the deadline: got %v", err)
			}
			if err := deliver(deadline, deadline.Add(time.Nanosecond)); !errors.Is(err, saml.ErrExpired) {
				t.Errorf("replayed across the deadline: got %v, want saml.ErrExpired", err)
			}
		})
	}
}
