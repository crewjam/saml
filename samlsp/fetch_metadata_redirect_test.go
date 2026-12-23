package samlsp

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// A redirect from an https metadata URL to one that is not https would let
// anyone on the network path supply the metadata, and with it the
// certificates the service provider trusts. FetchMetadata and
// FetchMetadataByEntityID do not follow it, whatever the redirect policy of
// the client. The signed variants do (saml-metadata-2.0-os §4.3.2), since
// they check a signature on what arrives.
func TestFetchMetadataRefusesRedirectFromHTTPSToHTTP(t *testing.T) {
	const entityID = "https://idp.example.org/idp"
	signer := testMetadataSigner(t)
	certs := []*x509.Certificate{signer.cert}
	metadata := signer.sign(t, signedTestEntity, nil)

	var fetchedOverHTTP atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetchedOverHTTP.Add(1)
		_, _ = w.Write(metadata)
	}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(metadata)
	}))
	defer secure.Close()
	redirect := func(to string) url.URL {
		srv := httptest.NewTLSServer(http.RedirectHandler(to, http.StatusFound))
		t.Cleanup(srv.Close)
		u, err := url.Parse(srv.URL)
		assert.NilError(t, err)
		return *u
	}
	client := secure.Client()

	toHTTP := redirect(plain.URL)
	upperCase := toHTTP
	upperCase.Scheme = "HTTPS"
	for _, tc := range []struct {
		name string
		url  url.URL
	}{
		{"redirect to http", toHTTP},
		{"redirect to http from an upper-case scheme", upperCase},
		{"redirect to http after one to https", redirect(toHTTP.String())},
	} {
		_, err := FetchMetadata(context.Background(), client, tc.url)
		assert.Check(t, is.ErrorContains(err, "refusing to follow a redirect"), tc.name)
		_, err = FetchMetadataByEntityID(context.Background(), client, tc.url, entityID)
		assert.Check(t, is.ErrorContains(err, "refusing to follow a redirect"), tc.name)
		assert.Check(t, is.Equal(int32(0), fetchedOverHTTP.Load()), tc.name)
	}
	assert.Check(t, client.CheckRedirect == nil, "the caller's client was changed")

	md, err := FetchSignedMetadata(context.Background(), client, toHTTP, certs)
	assert.NilError(t, err)
	assert.Check(t, is.Equal(entityID, md.EntityID))
	md, err = FetchSignedMetadataByEntityID(context.Background(), client, toHTTP, entityID, certs)
	assert.NilError(t, err)
	assert.Check(t, is.Equal(entityID, md.EntityID))
	assert.Check(t, is.Equal(int32(2), fetchedOverHTTP.Load()))

	// A redirect to https is followed, and the caller's policy still applies.
	toHTTPS := redirect(secure.URL)
	md, err = FetchMetadata(context.Background(), client, toHTTPS)
	assert.NilError(t, err)
	assert.Check(t, is.Equal(entityID, md.EntityID))
	strict := *client
	strict.CheckRedirect = func(*http.Request, []*http.Request) error { return errors.New("no redirects here") }
	_, err = FetchMetadata(context.Background(), &strict, toHTTPS)
	assert.Check(t, is.ErrorContains(err, "no redirects here"))
}
