package samlidp_test

import (
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/crewjam/saml/x/samlidp"
)

// TestMDQFailedLookupKeepsShortError checks that the failed lookups that
// MDQServiceProviders remembers do not hold errors as large as the answers
// they refused. An answer that is not signed metadata is refused with an
// error that repeats what was found in its place, and whoever sends a
// request chooses the entityID that is looked up, so the number of such
// errors is theirs to choose too.
func TestMDQFailedLookupKeepsShortError(t *testing.T) {
	keys(t)
	const lookups, size = 8, 1 << 20
	long := strings.Repeat("A", size)

	for _, tc := range []struct{ name, answer string }{
		{"not metadata", "<" + long + "/>"},
		{"unknown SignatureMethod", `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.net">` +
			`<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>` +
			`<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>` +
			`<SignatureMethod Algorithm="` + long + `"/>` +
			`<Reference URI=""><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>AAAA</DigestValue></Reference>` +
			`</SignedInfo><SignatureValue>AAAA</SignatureValue></Signature></EntityDescriptor>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fetches atomic.Int32
			// Over plain http, whoever is on the network path can write
			// the answer, though not sign it.
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				fetches.Add(1)
				_, _ = w.Write([]byte(tc.answer))
			}))
			t.Cleanup(s.Close)
			sps := samlidp.MDQServiceProviders(s.URL, samlidp.WithHTTPClient(s.Client()), samlidp.WithMetadataSigners(spCert))

			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			for i := range lookups {
				id := "https://sp" + strconv.Itoa(i) + ".example.net"
				_, err := sps(t.Context(), id)
				if err == nil || len(err.Error()) < size {
					t.Fatalf("%s: %.200v, want an error that repeats the answer", id, err)
				}
				// The failure is remembered, so this one is not fetched.
				_, err = sps(t.Context(), id)
				if err == nil || len(err.Error()) > 8192 {
					t.Fatalf("%s, remembered: %.200v, want a short error", id, err)
				}
			}
			// Two collections: the first leaves what a sync.Pool holds.
			runtime.GC()
			runtime.GC()
			runtime.ReadMemStats(&after)
			runtime.KeepAlive(sps)

			if n := fetches.Load(); n != lookups {
				t.Errorf("fetched %d times, want %d", n, lookups)
			}
			if after.HeapAlloc > before.HeapAlloc+lookups*size/8 {
				t.Errorf("%d failed lookups keep %d bytes in memory, for answers of %d", lookups, after.HeapAlloc-before.HeapAlloc, size)
			}
		})
	}
}
