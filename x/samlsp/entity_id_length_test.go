package samlsp_test

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/crewjam/saml/x/samlsp"
)

// The entityID of an IdP is chosen by whoever writes its metadata, and it
// is quoted by the errors that name the IdP. Any client can provoke such
// an error: a POST that carries no Response, for a login that was started
// at another IdP, fails with ErrUnexpectedIssuer. So metadata with an
// entityID of more than the 1024 characters that saml-metadata §2.2.1
// allows must be refused, both when it is parsed and by every call that
// is handed it, and the error must not quote the entityID.
func TestEntityIDLength(t *testing.T) {
	const entityID = "https://idp.testshib.org/idp/shibboleth"
	fixture := coreTestdata(t, "SP_IDPMetadata")
	parsed, err := samlsp.ParseMetadata(fixture)
	if err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name     string
		entityID string
		ok       bool
	}{
		{"1024 characters", entityID + strings.Repeat("a", 1024-len(entityID)), true},
		{"1024 characters of several bytes", entityID + strings.Repeat("€", 1024-len(entityID)), true},
		{"1025 characters", entityID + strings.Repeat("a", 1025-len(entityID)), false},
		{"1025 characters of several bytes", entityID + strings.Repeat("€", 1025-len(entityID)), false},
		// %q writes the single byte U+007F as four bytes.
		{"1 MB", entityID + strings.Repeat("\x7f", 1<<20), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			upload := bytes.Replace(fixture, []byte(entityID), []byte(tt.entityID), 1)
			_, parseErr := samlsp.ParseMetadata(upload)

			// The same entityID in metadata that never went through ParseMetadata.
			md := *parsed
			md.EntityID = tt.entityID
			cfg, err := samlsp.New(spEntityID, samlsp.StaticMetadata(&md))
			if err != nil {
				t.Fatal(err)
			}
			_, requestErr := cfg.AuthnRequest(t.Context(), "state-1")
			// An empty POST, answering a login that began at a different IdP.
			r := httptest.NewRequest(http.MethodPost, spACSURL, nil)
			_, responseErr := cfg.ParseResponse(t.Context(), r, samlsp.WithRequestID("id-1"),
				samlsp.WithExpectedIssuer("https://acme.example/idp"))

			if tt.ok {
				if parseErr != nil || requestErr != nil {
					t.Errorf("ParseMetadata: %v, AuthnRequest: %v", parseErr, requestErr)
				}
				if !errors.Is(responseErr, samlsp.ErrUnexpectedIssuer) {
					t.Errorf("ParseResponse: %v, want ErrUnexpectedIssuer", responseErr)
				}
				return
			}
			for what, err := range map[string]error{"ParseMetadata": parseErr, "AuthnRequest": requestErr, "ParseResponse": responseErr} {
				if err == nil {
					t.Errorf("%s accepted an entityID of %d bytes", what, len(tt.entityID))
				}
				// A *saml.InvalidResponseError keeps its detail in the error it wraps.
				for ; err != nil; err = errors.Unwrap(err) {
					if n := len(err.Error()); n > 200 {
						t.Errorf("%s: an error of %d bytes", what, n)
					}
				}
			}
		})
	}
}
