package samlmd

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crewjam/saml"
)

// testRemote returns a Remote for the entity "e" in the metadata body, whose
// clock the test sets, and the count of its fetches. Fetches fail while fail
// is set.
func testRemote(t *testing.T, body string, roles Roles) (r *Remote, now *time.Time, hits *atomic.Int32, fail *atomic.Bool) {
	t.Helper()
	now, hits, fail = new(time.Time), new(atomic.Int32), new(atomic.Bool)
	*now = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		if fail.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return &Remote{
		URL:    srv.URL,
		Prefix: "test",
		Parse: func(data []byte, now time.Time) (*saml.EntityDescriptor, error) {
			md, err := ParseByEntityID(data, "e")
			if err == nil {
				err = Expired(md, roles, now)
			}
			return md, err
		},
		Roles:           roles,
		Client:          srv.Client(),
		MaxSize:         1 << 20,
		RefreshInterval: time.Hour,
		MaxStale:        24 * time.Hour,
		Now:             func() time.Time { return *now },
	}, now, hits, fail
}

const mdNS = ` xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:x="urn:x"`

// TestRemoteZeroCacheDuration checks when metadata is fetched again: an
// explicit cacheDuration of zero, unlike an absent one, asks for that as
// soon as the least interval between fetches allows.
func TestRemoteZeroCacheDuration(t *testing.T) {
	const zero = ` cacheDuration="PT0S"`
	entity := func(attrs, roles string) string {
		return `<EntityDescriptor` + mdNS + ` entityID="e"` + attrs + `>` + roles + `</EntityDescriptor>`
	}
	aggregate := func(attrs, content string) string {
		return `<EntitiesDescriptor` + mdNS + attrs + `>` + content + `</EntitiesDescriptor>`
	}
	for _, tt := range []struct {
		name  string
		body  string
		roles Roles
		want  time.Duration
	}{
		{"absent", entity("", ""), IDPRoles, time.Hour},
		{"below the minimum", entity(` cacheDuration="PT30S"`, ""), IDPRoles, RetryInterval},
		{"the minimum", entity(` cacheDuration="PT1M"`, ""), IDPRoles, RetryInterval},
		{"above the minimum", entity(` cacheDuration="PT10M"`, ""), IDPRoles, 10 * time.Minute},
		{"negative", entity(` cacheDuration="-PT1S"`, ""), IDPRoles, time.Hour},
		{"qualified attribute", entity(` x:cacheDuration="PT0S"`, ""), IDPRoles, time.Hour},

		{"entity", entity(zero, ""), IDPRoles, RetryInterval},
		{"entity, other lexical form", entity(` cacheDuration="P0D"`, ""), IDPRoles, RetryInterval},
		{"entity, qualified entityID", entity(zero+` x:entityID="other"`, ""), IDPRoles, RetryInterval},
		{"entity, later validUntil", entity(zero+` validUntil="2026-01-01T00:30:00Z"`, ""), IDPRoles, RetryInterval},
		{"IDPSSODescriptor", entity(` cacheDuration="PT10M"`, `<IDPSSODescriptor`+zero+`/>`), IDPRoles, RetryInterval},
		{"AttributeAuthorityDescriptor", entity("", `<AttributeAuthorityDescriptor`+zero+`/>`), IDPRoles, RetryInterval},
		{"SPSSODescriptor", entity("", `<SPSSODescriptor`+zero+`/>`), SPRoles, RetryInterval},
		{"role not relied on", entity("", `<SPSSODescriptor`+zero+`/>`), IDPRoles, time.Hour},

		{"enclosing aggregate", aggregate(zero, entity(` cacheDuration="PT10M"`, "")), IDPRoles, RetryInterval},
		{"outer aggregate", aggregate(zero, aggregate(` cacheDuration="PT10M"`, entity("", ""))), IDPRoles, RetryInterval},
		{"inner aggregate", aggregate(` cacheDuration="PT10M"`, aggregate(zero, entity("", ""))), IDPRoles, RetryInterval},
		{"sibling aggregate", aggregate("", aggregate(zero, "")+entity("", "")), IDPRoles, time.Hour},
		{"sibling entity", aggregate("", `<EntityDescriptor entityID="other"`+zero+`/>`+entity("", "")), IDPRoles, time.Hour},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, now, hits, _ := testRemote(t, tt.body, tt.roles)
			start := *now
			for _, step := range []struct {
				at   time.Duration
				want int32
			}{
				{0, 1},
				{tt.want - 1, 1},
				{tt.want, 2},
				{2*tt.want - 1, 2},
				{2 * tt.want, 3},
			} {
				*now = start.Add(step.at)
				// However many the calls, there is one fetch.
				for range 3 {
					if _, err := r.Get(t.Context()); err != nil {
						t.Fatal(err)
					}
					r.Wait()
				}
				if n := hits.Load(); n != step.want {
					t.Fatalf("after %v: fetched %d times, want %d", step.at, n, step.want)
				}
			}
		})
	}
}

// TestRemoteZeroCacheDurationFailure checks that metadata with a
// cacheDuration of zero is still kept while refreshes fail, until its
// validUntil, and that they are shared and retried no sooner than any other.
func TestRemoteZeroCacheDurationFailure(t *testing.T) {
	r, now, hits, fail := testRemote(t,
		`<EntityDescriptor`+mdNS+` entityID="e" cacheDuration="PT0S" validUntil="2026-01-01T00:02:30Z"/>`, IDPRoles)
	start := *now
	if _, err := r.Get(t.Context()); err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	for _, step := range []struct {
		at      time.Duration
		want    int32
		expired bool
	}{
		{RetryInterval, 2, false},
		{2*RetryInterval - 1, 2, false},
		{2 * RetryInterval, 3, false},
		{3 * RetryInterval, 4, true},
		{4*RetryInterval - 1, 4, true},
	} {
		*now = start.Add(step.at)
		var wg sync.WaitGroup
		for range 10 {
			wg.Go(func() {
				if _, err := r.Get(t.Context()); (err != nil) != step.expired {
					t.Errorf("after %v: err = %v, want an error: %v", step.at, err, step.expired)
				}
			})
		}
		wg.Wait()
		r.Wait()
		if n := hits.Load(); n != step.want {
			t.Errorf("after %v: fetched %d times, want %d", step.at, n, step.want)
		}
	}
}
