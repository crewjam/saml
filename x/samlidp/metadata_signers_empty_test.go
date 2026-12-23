package samlidp_test

import (
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/crewjam/saml/x/samlidp"
	"github.com/crewjam/saml/x/samlsp"
)

// TestMetadataSignersWithoutCertificate checks that WithMetadataSigners
// with an empty list, which is what an application has after reading a
// signers file with no usable certificate in it, makes ParseMetadata and
// MDQServiceProviders refuse the document instead of loading it
// unverified.
func TestMetadataSignersWithoutCertificate(t *testing.T) {
	keys(t)
	unsigned, err := xml.Marshal(testSPMetadata(spEntityID))
	if err != nil {
		t.Fatal(err)
	}
	signedSP, err := samlsp.New(spEntityID, nil, samlsp.WithSigningKey(spKey, spCert), samlsp.SignMetadata)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signedSP.MetadataXML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	noSigners := samlidp.WithMetadataSigners()

	for _, tt := range []struct {
		name string
		data []byte
	}{
		{"unsigned", unsigned},
		{"signed", signed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := samlidp.ParseMetadata(tt.data); err != nil {
				t.Errorf("ParseMetadata without WithMetadataSigners: %v", err)
			}
			if _, err := samlidp.ParseMetadata(tt.data, noSigners); err == nil || !strings.Contains(err.Error(), "no certificate") {
				t.Errorf("ParseMetadata with no certificate: got %v, want an error for the missing certificate", err)
			}

			// Serve over https: that channel is acceptable when no signers
			// are asked for, which leaves the signature as the one thing the
			// metadata can be refused for.
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(tt.data) }))
			defer srv.Close()
			client := samlidp.WithHTTPClient(srv.Client())
			if _, err := samlidp.MDQServiceProviders(srv.URL, client)(t.Context(), spEntityID); err != nil {
				t.Errorf("MDQServiceProviders without WithMetadataSigners: %v", err)
			}
			_, err := samlidp.MDQServiceProviders(srv.URL, client, noSigners)(t.Context(), spEntityID)
			if err == nil || !strings.Contains(err.Error(), "no certificate") {
				t.Errorf("MDQServiceProviders with no certificate: got %v, want an error for the missing certificate", err)
			}
		})
	}
}
