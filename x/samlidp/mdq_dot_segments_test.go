package samlidp_test

import (
	"crypto/sha1" //nolint:gosec // the MDQ transformed identifier
	"encoding/hex"
	"encoding/xml"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/crewjam/saml/x/samlidp"
)

// The metadata of an entityID is taken from baseURL/entities and from
// nowhere else, also when the server decodes the path before it resolves
// dot segments, as the FileServer of net/http does: an entityID with a
// segment "." or ".." is unknown, and the service is not asked for it.
// With WithSHA1Identifiers the path holds no part of the entityID, and
// the service is asked.
func TestMDQDotSegments(t *testing.T) {
	dir := t.TempDir()
	var hits atomic.Int32
	files := http.FileServer(http.Dir(dir))
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		files.ServeHTTP(w, r)
	}))
	defer s.Close()

	const hashed = "https://sp.example.org/../saml"
	sum := sha1.Sum([]byte(hashed)) //nolint:gosec // the MDQ transformed identifier
	for _, tc := range []struct {
		entityID string
		file     string // on the web host, holding metadata that names entityID
		opts     []samlidp.MetadataOption
		asked    bool // a request for entityID reaches the service
		known    bool
	}{
		{entityID: "https://sp.example.org/saml", file: "mdq/entities/https:/sp.example.org/saml", asked: true, known: true},
		{entityID: "https://sp.example.org/..saml./...", file: "mdq/entities/https:/sp.example.org/..saml./...", asked: true, known: true},
		{entityID: hashed, file: "mdq/entities/{sha1}" + hex.EncodeToString(sum[:]), asked: true, known: true,
			opts: []samlidp.MetadataOption{samlidp.WithSHA1Identifiers()}},

		{entityID: "https://attacker.example.net/sp", file: "uploads/sp.xml", asked: true},

		{entityID: "https://attacker.example.net/../../../../uploads/evil.xml", file: "uploads/evil.xml"},
		{entityID: "../../uploads/evil2.xml", file: "uploads/evil2.xml"},
		{entityID: "../evil.xml", file: "mdq/evil.xml"},
		{entityID: "./evil.xml", file: "mdq/entities/evil.xml"},
		{entityID: "https://sp.example.org/./saml", file: "mdq/entities/https:/sp.example.org/saml"},
		{entityID: `..\evil.xml`, file: `mdq/entities/..\evil.xml`},
		{entityID: "..", file: "mdq/index.html"},
		{entityID: ".", file: "mdq/entities/index.html"},
	} {
		md := testSPMetadata(tc.entityID)
		md.SPSSODescriptors[0].AssertionConsumerServices[0].Location = "https://sp.example.org/acs"
		buf, err := xml.Marshal(md)
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(dir, filepath.FromSlash(tc.file))
		if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, buf, 0o600); err != nil {
			t.Fatal(err)
		}

		opts := append([]samlidp.MetadataOption{samlidp.WithHTTPClient(s.Client())}, tc.opts...)
		before := hits.Load()
		got, err := samlidp.MDQServiceProviders(s.URL+"/mdq", opts...)(t.Context(), tc.entityID)
		asked := hits.Load() != before
		switch {
		case tc.known && (err != nil || got.EntityID != tc.entityID):
			t.Errorf("%s: %v", tc.entityID, err)
		case !tc.known && !errors.Is(err, samlidp.ErrUnknownServiceProvider):
			t.Errorf("%s: metadata in %s accepted: %v", tc.entityID, tc.file, err)
		case asked != tc.asked:
			t.Errorf("%s: service asked: %v, want %v", tc.entityID, asked, tc.asked)
		}
	}
}
