package pending_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// While the IdP metadata cannot be fetched, the login handler of the
// Example must keep the reason (the metadata URL, what its host resolved
// to, what the server answered) in the log and answer the client with a
// fixed text.
func TestExampleLoginErrorIsLoggedNotSent(t *testing.T) {
	const metadataHost = "idp.example.com"

	// Host name lookups fail before any query is sent.
	resolver := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("no name server in this test")
		},
	}
	logged, logWriter := &bytes.Buffer{}, log.Writer()
	log.SetOutput(logged)
	t.Cleanup(func() {
		net.DefaultResolver = resolver
		log.SetOutput(logWriter)
	})

	// The Example registers its handlers on http.DefaultServeMux.
	t.Setenv("SAML_COOKIE_KEY", strings.Repeat("k", 32))
	mux := http.DefaultServeMux
	http.DefaultServeMux = http.NewServeMux()
	Example()
	sp := httptest.NewServer(http.DefaultServeMux)
	http.DefaultServeMux = mux
	t.Cleanup(sp.Close)

	resp, err := sp.Client().Get(sp.URL + "/login?next=/inbox")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}

	if resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusInternalServerError)
	}
	for _, cause := range []string{metadataHost, "metadata", "lookup"} {
		if strings.Contains(string(body), cause) {
			t.Errorf("the client was told why the login cannot start: %q", body)
			break
		}
	}
	if !strings.Contains(logged.String(), metadataHost) {
		t.Errorf("the log does not mention the failed metadata fetch from %s: %q", metadataHost, logged)
	}
}
