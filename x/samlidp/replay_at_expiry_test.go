package samlidp_test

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

// expiringReplayState is a ReplayState that does what the interface allows:
// it keeps each record until its expiry has passed by now, and no longer.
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

// A message is checked against the time read when it arrives, and recorded
// only once it has been validated. If its deadline passes in between, the
// record of its first use has expired, and the message must be refused all
// the same: both a signed AuthnRequest, and a message that another package
// records with Consume.
func TestReplayAtExpiry(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		// deliver returns a function that hands p's IdP the same message,
		// issued at issued, each time.
		deliver func(t *testing.T, p *pair, issued time.Time) func() error
	}{
		{"ParseAuthnRequest", func(t *testing.T, p *pair, _ time.Time) func() error {
			msg, err := p.sp.AuthnRequest(ctx, "")
			if err != nil {
				t.Fatal(err)
			}
			return func() error {
				_, err := p.idp.ParseAuthnRequest(ctx, browserRequest(t, msg))
				return err
			}
		}},
		{"Consume", func(_ *testing.T, p *pair, issued time.Time) func() error {
			return func() error {
				return p.idp.Consume(ctx, spEntityID, "LogoutRequest:id-1", issued.Add(saml.MaxIssueDelay))
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issued := time.Now().UTC().Truncate(time.Second)
			deadline := issued.Add(saml.MaxIssueDelay)
			clock := dsig.NewFakeClockAt(issued)
			setClock := func(at time.Time) { *clock = *dsig.NewFakeClockAt(at) }
			state := &expiringReplayState{now: clock.Now, records: map[string]time.Time{}}
			p := newPair(t,
				[]samlidp.Option{samlidp.WithClock(clock), samlidp.WithReplayState(state)},
				[]samlsp.Option{samlsp.SignAuthnRequests, samlsp.WithClock(dsig.NewFakeClockAt(issued))})
			message := tc.deliver(t, p, issued)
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
