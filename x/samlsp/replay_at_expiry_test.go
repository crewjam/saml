package samlsp_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	dsig "github.com/russellhaering/goxmldsig"

	"github.com/crewjam/saml"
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

// A Response is checked against the time read when it arrives, and its
// assertion is recorded only once it has been parsed and verified. If the
// assertion's deadline passes in between, the record of its first use has
// expired, and the Response must be refused all the same: a bearer
// assertion is accepted only once (saml-profiles §4.1.4.5).
func TestParseResponseReplayAtExpiry(t *testing.T) {
	key, cert := fixtureKeyPair(t)
	// The fixtures were issued at 15:04:05.123, and saml.MaxIssueDelay is
	// the first of their deadlines.
	deadline := time.Date(2025, 6, 2, 15, 4, 5, 123e6, time.UTC).Add(saml.MaxIssueDelay)
	for _, fx := range idpFixtures {
		if !strings.HasPrefix(fx.name, "Entra ID") || fx.requestID == "" || fx.refusedWith != nil {
			continue
		}
		t.Run(fx.name, func(t *testing.T) {
			clock := dsig.NewFakeClockAt(fx.now)
			setClock := func(at time.Time) { *clock = *dsig.NewFakeClockAt(at) }
			state := &expiringReplayState{records: map[string]time.Time{}}
			cfg, err := samlsp.New(fx.entityID, samlsp.StaticMetadataBytes(coreTestdata(t, fx.metadata)),
				samlsp.WithACSURL(fx.acsURL), samlsp.WithSigningKey(key, cert),
				samlsp.WithClock(clock), samlsp.WithReplayState(state),
				samlsp.WithAlgorithmPolicy(nil)) // The fixtures' SP key has 1024 bits.
			if err != nil {
				t.Fatal(err)
			}
			form := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(coreTestdata(t, fx.response))}}
			// parse delivers the Response at arrives; the clock reads
			// recorded by the time the assertion reaches the replay state.
			parse := func(arrives, recorded time.Time) error {
				setClock(arrives)
				state.now = func() time.Time {
					setClock(recorded)
					return recorded
				}
				r := httptest.NewRequest(http.MethodPost, fx.acsURL, strings.NewReader(form.Encode()))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				_, err := cfg.ParseResponse(t.Context(), r, samlsp.WithRequestID(fx.requestID))
				return err
			}

			if err := parse(fx.now, fx.now); err != nil {
				t.Fatalf("first delivery: %v (%v)", err, errors.Unwrap(err))
			}
			if err := parse(fx.now, fx.now); !errors.Is(err, saml.ErrAssertionReplayed) {
				t.Errorf("replayed at once: got %v (%v)", err, errors.Unwrap(err))
			}
			// The deadline is inclusive: the record is still held at it.
			if err := parse(deadline, deadline); !errors.Is(err, saml.ErrAssertionReplayed) {
				t.Errorf("replayed at the deadline: got %v (%v)", err, errors.Unwrap(err))
			}
			if err := parse(deadline, deadline.Add(time.Nanosecond)); !errors.Is(err, saml.ErrExpired) {
				t.Errorf("replayed across the deadline: got %v (%v), want saml.ErrExpired", err, errors.Unwrap(err))
			}
		})
	}
}
