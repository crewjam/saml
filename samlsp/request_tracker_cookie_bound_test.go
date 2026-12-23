package samlsp

import (
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	dsig "github.com/russellhaering/goxmldsig"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
	"gotest.tools/v3/golden"

	"github.com/crewjam/saml"
)

// decodeCountingCodec is a TrackedRequestCodec that counts the cookies it
// decodes. With the default codec each one is a signature verification.
type decodeCountingCodec struct {
	TrackedRequestCodec
	decoded *int
}

func (c decodeCountingCodec) Decode(signed string) (*TrackedRequest, error) {
	*c.decoded++
	return c.TrackedRequestCodec.Decode(signed)
}

// requestCookie is a cookie for Request.AddCookie, which sends only its name
// and value.
func requestCookie(name, value string) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode}
}

// A request may carry thousands of cookies that have the tracker's prefix.
// GetTrackedRequests decodes a bounded number of them: the one the RelayState
// names and the last ones, which a browser set most recently.
func TestCookieRequestTrackerBoundsCookiesDecoded(t *testing.T) {
	opts := Options{
		URL:   mustParseURL("https://sp.example.com/"),
		Key:   covRSAKey(t),
		Clock: dsig.NewFakeClockAt(time.Date(2020, 6, 1, 12, 0, 0, 0, time.UTC)),
	}
	sp := DefaultServiceProvider(opts)
	tracker := DefaultRequestTracker(opts, &sp)
	decoded := 0
	tracker.Codec = decodeCountingCodec{TrackedRequestCodec: tracker.Codec, decoded: &decoded}

	pending := func(index string) TrackedRequest {
		return TrackedRequest{Index: index, SAMLRequestID: "id-" + index, URI: "/app"}
	}
	cookie := func(index string) *http.Cookie {
		value, err := tracker.Codec.Encode(pending(index))
		assert.NilError(t, err)
		return requestCookie(tracker.cookieName(index), value)
	}
	junk := func(n int) []*http.Cookie {
		cookies := make([]*http.Cookie, 0, 2*n)
		for i := 0; i < n; i++ {
			cookies = append(cookies, requestCookie(fmt.Sprintf("saml_junk%d", i), "garbage"), requestCookie("unrelated", "x"))
		}
		return cookies
	}
	upToTheBound := make([]*http.Cookie, 0, maxTrackedRequestCookies)
	wantUpToTheBound := make([]TrackedRequest, 0, maxTrackedRequestCookies)
	for i := 0; i < maxTrackedRequestCookies; i++ {
		upToTheBound = append(upToTheBound, cookie(fmt.Sprintf("login%d", i)))
		wantUpToTheBound = append(wantUpToTheBound, pending(fmt.Sprintf("login%d", i)))
	}
	const encodedIndex = "/dashboard?x=1" // as a RelayStateFunc may return: not a cookie name

	for _, tc := range []struct {
		name       string
		relayState string
		cookies    []*http.Cookie
		want       []TrackedRequest
	}{
		{
			name:    "as many as the bound are all decoded",
			cookies: upToTheBound,
			want:    wantUpToTheBound,
		},
		{
			name:    "junk only",
			cookies: junk(10 * maxTrackedRequestCookies),
			want:    []TrackedRequest{},
		},
		{
			name:    "the most recent are kept",
			cookies: slices.Concat([]*http.Cookie{cookie("old")}, junk(2*maxTrackedRequestCookies), []*http.Cookie{cookie("recent")}),
			want:    []TrackedRequest{pending("recent")},
		},
		{
			name:       "the one the RelayState names is kept",
			relayState: "old",
			cookies:    slices.Concat([]*http.Cookie{cookie("old")}, junk(2*maxTrackedRequestCookies), []*http.Cookie{cookie("recent")}),
			want:       []TrackedRequest{pending("old"), pending("recent")},
		},
		{
			name:       "the one the RelayState names has an encoded name",
			relayState: encodedIndex,
			cookies:    slices.Concat([]*http.Cookie{cookie(encodedIndex)}, junk(2*maxTrackedRequestCookies)),
			want:       []TrackedRequest{pending(encodedIndex)},
		},
		{
			name:       "the one the RelayState names is among the most recent",
			relayState: "recent",
			cookies:    slices.Concat([]*http.Cookie{cookie("old")}, junk(2*maxTrackedRequestCookies), []*http.Cookie{cookie("recent")}),
			want:       []TrackedRequest{pending("recent")},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			form := url.Values{"SAMLResponse": {"x"}}
			if tc.relayState != "" {
				form.Set("RelayState", tc.relayState)
			}
			r := httptest.NewRequest(http.MethodPost, "https://sp.example.com/saml/acs", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			assert.NilError(t, r.ParseForm())
			for _, c := range tc.cookies {
				r.AddCookie(c)
			}

			decoded = 0
			got := tracker.GetTrackedRequests(r)
			assert.Check(t, is.DeepEqual(tc.want, got))
			assert.Check(t, decoded <= maxTrackedRequestCookies, "decoded %d cookies", decoded)
		})
	}

	t.Run("form not parsed", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "https://sp.example.com/saml/acs", nil)
		for _, c := range slices.Concat(junk(2*maxTrackedRequestCookies), []*http.Cookie{cookie("recent")}) {
			r.AddCookie(c)
		}
		decoded = 0
		got := tracker.GetTrackedRequests(r)
		assert.Check(t, is.DeepEqual([]TrackedRequest{pending("recent")}, got))
		assert.Check(t, decoded <= maxTrackedRequestCookies, "decoded %d cookies", decoded)
	})
}

// The ACS and the SLO endpoint read the tracking cookies before they look at
// the SAML message, so anyone can have them decoded: a request with garbage
// for a SAMLResponse costs a bounded number of signature verifications.
func TestMiddlewareBoundsTrackingCookiesDecoded(t *testing.T) {
	var idpMetadata saml.EntityDescriptor
	assert.NilError(t, xml.Unmarshal(golden.Get(t, "idp_metadata.xml"), &idpMetadata))
	m, err := New(Options{
		URL:         mustParseURL("https://sp.example.com/"),
		Key:         covRSAKey(t),
		Certificate: mustParseCertificate(golden.Get(t, "cert.pem")),
		IDPMetadata: &idpMetadata,
		Clock:       dsig.NewFakeClockAt(time.Date(2020, 6, 1, 12, 0, 0, 0, time.UTC)),
	})
	assert.NilError(t, err)
	m.OnError = func(w http.ResponseWriter, _ *http.Request, _ error) {
		http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
	}

	decoded := 0
	requestTracker := m.RequestTracker.(CookieRequestTracker)
	requestTracker.Codec = decodeCountingCodec{TrackedRequestCodec: requestTracker.Codec, decoded: &decoded}
	m.RequestTracker = requestTracker
	logoutRequestTracker := m.LogoutRequestTracker.(CookieRequestTracker)
	logoutRequestTracker.Codec = decodeCountingCodec{TrackedRequestCodec: logoutRequestTracker.Codec, decoded: &decoded}
	m.LogoutRequestTracker = logoutRequestTracker

	for _, tc := range []struct {
		name   string
		target string
		prefix string
	}{
		{"ACS", "https://sp.example.com/saml/acs", requestTracker.NamePrefix},
		{"SLO", "https://sp.example.com/saml/slo", logoutRequestTracker.NamePrefix},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, tc.target, strings.NewReader("SAMLResponse=x"))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for i := 0; i < 10*maxTrackedRequestCookies; i++ {
				r.AddCookie(requestCookie(tc.prefix+"junk", "garbage"))
			}

			decoded = 0
			w := httptest.NewRecorder()
			m.ServeHTTP(w, r)
			assert.Check(t, is.Equal(http.StatusForbidden, w.Code))
			assert.Check(t, is.Equal(maxTrackedRequestCookies, decoded))
		})
	}
}
