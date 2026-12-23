package samlmd

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/crewjam/saml"
)

// TestRemoteKeptError checks what a Remote remembers of a failed fetch and
// returns to the calls made before the retry. An error with a short
// message is remembered as it is. One with a long message, which may be as
// large as the document it refuses, is replaced by an error that has only
// the start of the message and no reference to the error of the fetch.
func TestRemoteKeptError(t *testing.T) {
	for _, tc := range []struct {
		name string
		text string // the document, which the error of Parse repeats
		cut  bool
	}{
		{"short", "EntityDescriptor", false},
		{"longest kept", strings.Repeat("A", maxKeptErrorLength-len(": "+saml.ErrMalformedMessage.Error())), false},
		{"long", strings.Repeat("A", 1<<20), true},
		{"long, cut within a character", "A" + strings.Repeat("é", 1<<19), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fetches atomic.Int32
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				fetches.Add(1)
				_, _ = w.Write([]byte(tc.text))
			}))
			t.Cleanup(s.Close)
			r := &Remote{
				URL:    s.URL,
				Client: s.Client(),
				Parse: func(data []byte, _ time.Time) (*saml.EntityDescriptor, error) {
					return nil, fmt.Errorf("%s: %w", data, saml.ErrMalformedMessage)
				},
				MaxSize:         2 << 20,
				RefreshInterval: time.Hour,
			}

			// A call that waits for the fetch gets the whole error.
			_, fetched := r.Get(t.Context())
			if !errors.Is(fetched, saml.ErrMalformedMessage) || !strings.HasPrefix(fetched.Error(), tc.text) {
				t.Fatalf("fetched: %.100v", fetched)
			}

			_, kept := r.Get(t.Context())
			if n := fetches.Load(); n != 1 {
				t.Fatalf("fetched %d times, want 1", n)
			}
			if !tc.cut {
				if kept != fetched {
					t.Errorf("kept: %.100v, want the error of the fetch", kept)
				}
				return
			}
			msg := kept.Error()
			if len(msg) > maxKeptErrorLength+len("... (1048576 more bytes)") {
				t.Errorf("the kept error is %d bytes long", len(msg))
			}
			if !strings.HasPrefix(msg, tc.text[:maxKeptErrorLength/2]) || !utf8.ValidString(msg) {
				t.Errorf("kept: %.100q...%.50q", msg, msg[len(msg)-50:])
			}
			// Wrapping the error of the fetch would keep all of it alive.
			if errors.Is(kept, saml.ErrMalformedMessage) || errors.Unwrap(kept) != nil {
				t.Error("the kept error wraps the error of the fetch")
			}
		})
	}
}
