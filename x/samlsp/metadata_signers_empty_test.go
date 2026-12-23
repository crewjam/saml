package samlsp_test

import (
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/crewjam/saml/x/samlsp"
)

// TestMetadataSignersWithoutCertificate checks that WithMetadataSigners
// with an empty list, which is what an application has after reading a
// signers file with no usable certificate in it, makes every metadata
// source refuse the document instead of loading it unverified.
func TestMetadataSignersWithoutCertificate(t *testing.T) {
	const entityID = "https://idp.example.com/metadata"
	ti := newTestIDP(t)
	unsigned, err := xml.Marshal(ti.idp.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	noSigners := samlsp.WithMetadataSigners()

	for _, tt := range []struct {
		name string
		data []byte
	}{
		{"unsigned", unsigned},
		{"signed", signedIDPMetadata(t, ti)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Serve over https: that channel is acceptable when no signers
			// are asked for, which leaves the signature as the one thing the
			// metadata can be refused for.
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(tt.data) }))
			defer srv.Close()
			client := samlsp.WithHTTPClient(srv.Client())

			for _, f := range []struct {
				name string
				get  func(opts ...samlsp.MetadataOption) samlsp.MetadataFunc
			}{
				{"StaticMetadataBytes", func(opts ...samlsp.MetadataOption) samlsp.MetadataFunc {
					return samlsp.StaticMetadataBytes(tt.data, opts...)
				}},
				{"RemoteMetadata", func(opts ...samlsp.MetadataOption) samlsp.MetadataFunc {
					return samlsp.RemoteMetadata(srv.URL, append(opts, client, samlsp.WithIdentityProviderEntityID(entityID))...)
				}},
				{"MDQMetadata", func(opts ...samlsp.MetadataOption) samlsp.MetadataFunc {
					return samlsp.MDQMetadata(srv.URL, entityID, append(opts, client)...)
				}},
			} {
				if md, err := f.get()(t.Context()); err != nil || md.EntityID != entityID {
					t.Errorf("%s without WithMetadataSigners: got %v, %v", f.name, md, err)
				}
				if _, err := f.get(noSigners)(t.Context()); err == nil || !strings.Contains(err.Error(), "no certificate") {
					t.Errorf("%s with no certificate: got %v, want an error for the missing certificate", f.name, err)
				}
			}
			if _, err := samlsp.ParseMetadata(tt.data, noSigners); err == nil || !strings.Contains(err.Error(), "no certificate") {
				t.Errorf("ParseMetadata with no certificate: got %v, want an error for the missing certificate", err)
			}

			// An empty list still asks for signed metadata, so RemoteMetadata
			// goes on requiring the entity ID to pin.
			_, err := samlsp.RemoteMetadata(srv.URL, client, noSigners)(t.Context())
			if err == nil || !strings.Contains(err.Error(), "WithIdentityProviderEntityID") {
				t.Errorf("RemoteMetadata with no certificate and no entity ID: got %v", err)
			}
		})
	}
}
