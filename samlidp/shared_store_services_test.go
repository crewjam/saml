package samlidp

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
	"gotest.tools/v3/golden"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/logger"
)

const (
	sharedEntityID      = "https://example.com/saml2/metadata"
	sharedOtherEntityID = "https://example.com/other/metadata"
	sharedACS           = "https://example.com/saml2/acs"
	sharedNewACS        = "https://example.com/new/acs"
)

// newSharedStoreServer starts a server on store, the way each server of a
// deployment that runs several of them on one Store is started.
func newSharedStoreServer(t *testing.T, store Store) *Server {
	t.Helper()
	server, err := New(Options{
		URL:         mustParseURL("https://idp.example.com"),
		Key:         mustParsePrivateKey(golden.Get(t, "idp_key.pem")),
		Certificate: mustParseCertificate(golden.Get(t, "idp_cert.pem")),
		Logger:      logger.DefaultLogger,
		Store:       store,
	})
	assert.NilError(t, err)
	return server
}

// sendVendorService sends server a request for /services/vendor and
// requires the answer to be 204 No Content.
func sendVendorService(t *testing.T, server *Server, method, body string) {
	t.Helper()
	w := httptest.NewRecorder()
	r := httptest.NewRequest(method, "https://idp.example.com/services/vendor", strings.NewReader(body))
	server.ServeHTTP(w, r)
	assert.Assert(t, is.Equal(http.StatusNoContent, w.Code))
}

// legacyService returns metadata as a version from before RawMetadata
// would have stored it: with the decoded Metadata only.
func legacyService(t *testing.T, metadata string) *Service {
	t.Helper()
	md, err := getSPMetadata(strings.NewReader(metadata))
	assert.NilError(t, err)
	return &Service{Name: "vendor", Metadata: *md}
}

// When one server replaces or deletes a service, the other servers on the
// same Store use the new metadata, or stop accepting the service provider.
func TestServersSharingAStoreAgreeOnServices(t *testing.T) {
	metadata := string(golden.Get(t, "sp_metadata.xml"))
	newMetadata := strings.ReplaceAll(metadata, sharedACS, sharedNewACS)
	assert.Assert(t, newMetadata != metadata)
	otherMetadata := strings.ReplaceAll(metadata, sharedEntityID, sharedOtherEntityID)
	assert.Assert(t, otherMetadata != metadata)

	// acs is the endpoint that every server must report for entityID. An
	// empty acs means that no server may know the entity ID.
	type lookup struct{ entityID, acs string }

	testCases := []struct {
		name string
		// stored holds, by store ID, what is in the Store before the
		// servers start. If nil, "vendor" is stored with the fixture
		// metadata.
		stored map[string]*Service
		// change runs after both servers have started.
		change func(t *testing.T, first *Server, store Store)
		want   []lookup
	}{
		{
			name:   "unchanged",
			change: func(*testing.T, *Server, Store) {},
			want:   []lookup{{sharedEntityID, sharedACS}},
		},
		{
			name: "metadata replaced",
			change: func(t *testing.T, first *Server, _ Store) {
				sendVendorService(t, first, http.MethodPut, newMetadata)
			},
			want: []lookup{{sharedEntityID, sharedNewACS}},
		},
		{
			// The old entity ID comes first: looking it up is what makes
			// the second server read the service again.
			name: "replaced by another entity",
			change: func(t *testing.T, first *Server, _ Store) {
				sendVendorService(t, first, http.MethodPut, otherMetadata)
			},
			want: []lookup{{sharedEntityID, ""}, {sharedOtherEntityID, sharedACS}},
		},
		{
			name: "deleted",
			change: func(t *testing.T, first *Server, _ Store) {
				sendVendorService(t, first, http.MethodDelete, "")
			},
			want: []lookup{{sharedEntityID, ""}},
		},
		{
			name: "deleted, another service has the entity ID",
			stored: map[string]*Service{
				"vendor":  {Name: "vendor", RawMetadata: []byte(metadata)},
				"vendor2": {Name: "vendor2", RawMetadata: []byte(newMetadata)},
			},
			change: func(t *testing.T, first *Server, _ Store) {
				sendVendorService(t, first, http.MethodDelete, "")
			},
			want: []lookup{{sharedEntityID, sharedNewACS}},
		},
		{
			name:   "stored by an earlier version, unchanged",
			stored: map[string]*Service{"vendor": legacyService(t, metadata)},
			change: func(*testing.T, *Server, Store) {},
			want:   []lookup{{sharedEntityID, sharedACS}},
		},
		{
			name:   "stored by an earlier version, replaced by an earlier version",
			stored: map[string]*Service{"vendor": legacyService(t, metadata)},
			change: func(t *testing.T, _ *Server, store Store) {
				assert.NilError(t, store.Put("/services/vendor", legacyService(t, newMetadata)))
			},
			want: []lookup{{sharedEntityID, sharedNewACS}},
		},
		{
			name:   "stored by an earlier version, replaced",
			stored: map[string]*Service{"vendor": legacyService(t, metadata)},
			change: func(t *testing.T, first *Server, _ Store) {
				sendVendorService(t, first, http.MethodPut, newMetadata)
			},
			want: []lookup{{sharedEntityID, sharedNewACS}},
		},
		{
			name:   "stored by an earlier version, deleted",
			stored: map[string]*Service{"vendor": legacyService(t, metadata)},
			change: func(t *testing.T, first *Server, _ Store) {
				sendVendorService(t, first, http.MethodDelete, "")
			},
			want: []lookup{{sharedEntityID, ""}},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := &MemoryStore{}
			if tc.stored == nil {
				tc.stored = map[string]*Service{"vendor": {Name: "vendor", RawMetadata: []byte(metadata)}}
			}
			for id, service := range tc.stored {
				assert.NilError(t, store.Put("/services/"+id, service))
			}
			servers := []*Server{newSharedStoreServer(t, store), newSharedStoreServer(t, store)}
			for _, server := range servers {
				_, err := server.GetServiceProvider(nil, sharedEntityID)
				assert.NilError(t, err)
			}

			tc.change(t, servers[0], store)

			for _, want := range tc.want {
				for i, server := range servers {
					got, err := server.GetServiceProvider(nil, want.entityID)
					if want.acs == "" {
						assert.Check(t, is.ErrorIs(err, os.ErrNotExist), "server %d, %s", i, want.entityID)
						continue
					}
					assert.NilError(t, err, "server %d, %s", i, want.entityID)
					assert.Check(t, is.DeepEqual([]string{want.acs}, acsLocations(got)), "server %d, %s", i, want.entityID)

					// What the Store still holds is not loaded a second
					// time: the very same metadata is returned.
					again, err := server.GetServiceProvider(nil, want.entityID)
					assert.NilError(t, err)
					assert.Check(t, got == again, "server %d, %s", i, want.entityID)
				}
			}
		})
	}
}

// A server that cannot read the Store does not know whether a service is
// still registered, and does not fall back on its own copy to accept the
// service provider.
func TestGetServiceProviderFailsWhenStoreFails(t *testing.T) {
	store := &covStore{}
	server := newSharedStoreServer(t, store)
	sendVendorService(t, server, http.MethodPut, string(golden.Get(t, "sp_metadata.xml")))
	_, err := server.GetServiceProvider(nil, sharedEntityID)
	assert.NilError(t, err)

	store.getErr = func(string) error { return errCovStore }
	_, err = server.GetServiceProvider(nil, sharedEntityID)
	assert.Check(t, is.ErrorIs(err, errCovStore))

	store.getErr = nil
	_, err = server.GetServiceProvider(nil, sharedEntityID)
	assert.NilError(t, err)
}

// An AuthnRequest from a service provider that another server has deleted
// is refused at /sso.
func TestSSORefusesServiceDeletedAtAnotherServer(t *testing.T) {
	store := &MemoryStore{}
	first := newSharedStoreServer(t, store)
	sendVendorService(t, first, http.MethodPut, string(golden.Get(t, "sp_metadata.xml")))
	second := newSharedStoreServer(t, store)

	sp := saml.ServiceProvider{
		EntityID:    sharedEntityID,
		AcsURL:      mustParseURL(sharedACS),
		IDPMetadata: first.IDP.Metadata(),
	}
	sso := func(server *Server) int {
		t.Helper()
		u, err := sp.MakeRedirectAuthenticationRequest("")
		assert.NilError(t, err)
		w := httptest.NewRecorder()
		server.ServeHTTP(w, httptest.NewRequest(http.MethodGet, u.String(), nil))
		return w.Code
	}

	// There is no session yet, so an accepted request gets the login form.
	assert.Check(t, is.Equal(http.StatusOK, sso(first)))
	assert.Check(t, is.Equal(http.StatusOK, sso(second)))

	sendVendorService(t, first, http.MethodDelete, "")
	assert.Check(t, is.Equal(http.StatusBadRequest, sso(first)))
	assert.Check(t, is.Equal(http.StatusBadRequest, sso(second)))
}
