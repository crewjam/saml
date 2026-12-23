package samlsp_test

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

// Applications copy the login handlers of this package's Examples. While
// the IdP metadata cannot be fetched, such a handler must keep the reason
// (the metadata URL, what its host resolved to, what the server answered)
// in the log and answer the client with a fixed text.
func TestExampleLoginErrorIsLoggedNotSent(t *testing.T) {
	for _, tc := range []struct {
		name         string
		example      func()
		path         string
		metadataHost string
		status       int
	}{
		{"Example", Example, "/login", "idp.example.com", http.StatusInternalServerError},
		{"ExampleMetadataFunc", ExampleMetadataFunc, "/acme/login", "acme.okta.example", http.StatusNotFound},
		{"ExampleWithHTTPClient", ExampleWithHTTPClient, "/login", "idp.example.com", http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logged := failExampleMetadataFetch(t)
			sp := serveExampleHandlers(t, tc.example)

			resp, err := sp.Client().Get(sp.URL + tc.path)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}

			if resp.StatusCode != tc.status {
				t.Errorf("status = %d, want %d", resp.StatusCode, tc.status)
			}
			for _, cause := range []string{tc.metadataHost, "metadata", "lookup"} {
				if strings.Contains(string(body), cause) {
					t.Errorf("the client was told why the login cannot start: %q", body)
					break
				}
			}
			if !strings.Contains(logged.String(), tc.metadataHost) {
				t.Errorf("the log does not mention the failed metadata fetch from %s: %q", tc.metadataHost, logged)
			}
		})
	}
}

// failExampleMetadataFetch makes every host name lookup in this process
// fail before any query is sent, so the RemoteMetadata of an Example has
// no document to return. It returns what the Example's handlers log.
func failExampleMetadataFetch(t *testing.T) *bytes.Buffer {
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
	return logged
}

// serveExampleHandlers runs an Example and serves the handlers it
// registered with http.HandleFunc.
func serveExampleHandlers(t *testing.T, example func()) *httptest.Server {
	key := cookieKey
	cookieKey = make([]byte, 32)
	mux := http.DefaultServeMux
	http.DefaultServeMux = http.NewServeMux()
	example()
	sp := httptest.NewServer(http.DefaultServeMux)
	http.DefaultServeMux = mux
	cookieKey = key
	t.Cleanup(sp.Close)
	return sp
}
