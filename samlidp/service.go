package samlidp

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"os"
	"sort"

	"github.com/crewjam/saml"
)

// Service represents a configured SP for whom this IDP provides authentication services.
type Service struct {
	// Name is the name of the service provider
	Name string

	// Metadata is the metadata of the service provider. When RawMetadata is
	// set, Metadata is parsed from it and is not itself stored.
	Metadata saml.EntityDescriptor

	// RawMetadata is the metadata document exactly as HandlePutService
	// received it, XML signatures and all, or, if the server has
	// SPMetadataCertificates, only the content of it that the verified
	// signature covers. Services stored by earlier versions have only
	// Metadata.
	RawMetadata []byte `json:",omitempty"`
}

// MarshalJSON implements json.Marshaler. A Service with RawMetadata is
// stored as its Name and RawMetadata only: the parsed Metadata can hold XML
// signatures (*etree.Element), which do not survive a JSON round trip.
func (s Service) MarshalJSON() ([]byte, error) {
	if len(s.RawMetadata) == 0 {
		type alias Service
		return json.Marshal(alias(s))
	}
	return json.Marshal(struct {
		Name        string
		RawMetadata []byte
	}{Name: s.Name, RawMetadata: s.RawMetadata})
}

// UnmarshalJSON implements json.Unmarshaler. A Service stored with
// RawMetadata gets its Metadata parsed from it. A Service stored by an
// earlier version is decoded from its JSON-encoded Metadata; any XML
// signatures in it, which cannot be decoded from JSON, are left out.
func (s *Service) UnmarshalJSON(data []byte) error {
	var stored struct {
		Name        string
		RawMetadata []byte
	}
	if err := json.Unmarshal(data, &stored); err != nil {
		return err
	}
	if len(stored.RawMetadata) == 0 {
		return s.unmarshalLegacyJSON(data)
	}
	md, err := parseSPMetadata(stored.RawMetadata)
	if err != nil {
		return err
	}
	*s = Service{Name: stored.Name, Metadata: *md, RawMetadata: stored.RawMetadata}
	return nil
}

// unmarshalLegacyJSON decodes a Service stored without RawMetadata.
func (s *Service) unmarshalLegacyJSON(data []byte) error {
	type alias Service
	err := json.Unmarshal(data, (*alias)(s))
	if err == nil {
		return nil
	}
	stripped, stripErr := stripJSONSignatures(data)
	if stripErr != nil || stripped == nil {
		return err
	}
	*s = Service{}
	return json.Unmarshal(stripped, (*alias)(s))
}

// stripJSONSignatures removes the non-null "Signature" members from the
// JSON-encoded Metadata of a Service. It returns nil if there were none.
func stripJSONSignatures(data []byte) ([]byte, error) {
	var v map[string]interface{}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if !deleteSignatures(v["Metadata"]) {
		return nil, nil
	}
	return json.Marshal(v)
}

// deleteSignatures removes, from v and everything in it, the "Signature"
// members whose value is an object. It reports whether it removed any.
func deleteSignatures(v interface{}) bool {
	removed := false
	switch v := v.(type) {
	case map[string]interface{}:
		if _, ok := v["Signature"].(map[string]interface{}); ok {
			delete(v, "Signature")
			removed = true
		}
		for _, child := range v {
			removed = deleteSignatures(child) || removed
		}
	case []interface{}:
		for _, child := range v {
			removed = deleteSignatures(child) || removed
		}
	}
	return removed
}

// GetServiceProvider returns the Service Provider metadata for the
// service provider ID, which is typically the service provider's
// metadata URL. If an appropriate service provider cannot be found then
// the returned error must be os.ErrNotExist.
func (s *Server) GetServiceProvider(_ *http.Request, serviceProviderID string) (*saml.EntityDescriptor, error) {
	s.idpConfigMu.RLock()
	defer s.idpConfigMu.RUnlock()
	rv, ok := s.serviceProviders[serviceProviderID]
	if !ok {
		return nil, os.ErrNotExist
	}
	return rv, nil
}

// HandleListServices handles the `GET /services/` request and responds with a JSON formatted list
// of service names.
func (s *Server) HandleListServices(w http.ResponseWriter, _ *http.Request) {
	services, err := s.Store.List("/services/")
	if err != nil {
		s.logger.Printf("ERROR: %s", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	err = json.NewEncoder(w).Encode(struct {
		Services []string `json:"services"`
	}{Services: services})
	if err != nil {
		s.logger.Printf("ERROR: %s", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
	}
}

// HandleGetService handles the `GET /services/:id` request and responds with the service
// metadata in XML format.
func (s *Server) HandleGetService(w http.ResponseWriter, r *http.Request) {
	service := Service{}
	err := s.Store.Get(fmt.Sprintf("/services/%s", r.PathValue("id")), &service)
	if err != nil {
		s.storeError(w, err)
		return
	}
	if len(service.RawMetadata) > 0 {
		w.Header().Set("Content-Type", "application/samlmetadata+xml")
		_, err = w.Write(service.RawMetadata)
	} else {
		err = xml.NewEncoder(w).Encode(service.Metadata)
	}
	if err != nil {
		s.logger.Printf("ERROR: %s", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
	}
}

// HandlePutService handles the `PUT /shortcuts/:id` request. It accepts the XML-formatted
// service metadata in the request body and stores it.
//
// If SPMetadataCertificates is set, the metadata must be signed with one of
// them, and only the content the signature covers is stored; unsigned
// metadata, metadata whose signature does not verify, or metadata whose
// validUntil has passed, is refused with 400 Bad Request.
//
// Each of SPMetadataCertificates signs for any entity ID, so the signature
// does not say that the metadata may replace that of a service stored under
// another :id. Metadata whose entity ID another service has is then refused
// with 409 Conflict: delete that service first to move the entity ID.
//
// Without SPMetadataCertificates the request body is stored as it was
// received (see Service.RawMetadata), and GET /services/:id returns it
// unchanged. With them, what is stored and returned is the signed content
// (see saml.VerifyMetadataSignature), so that a restarted server, which
// parses the stored document again, registers what this one verified.
func (s *Server) HandlePutService(w http.ResponseWriter, r *http.Request) {
	service := Service{}

	data, err := readSPMetadata(r.Body)
	if err != nil {
		s.logger.Printf("ERROR: %s", err)
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	metadata, data, err := verifiedSPMetadata(data, s.SPMetadataCertificates, s.now())
	if err != nil {
		s.logger.Printf("ERROR: %s", err)
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}

	service.Metadata = *metadata
	service.RawMetadata = data

	id := r.PathValue("id")
	s.servicesMu.Lock()
	defer s.servicesMu.Unlock()

	// The signature vouches for the metadata, not for the service it is
	// sent as: a service provider whose certificate is trusted must not
	// take the place of another one by publishing metadata with the
	// other's entity ID.
	if len(s.SPMetadataCertificates) > 0 {
		if other, ok := s.serviceWithEntityID(metadata.EntityID, id); ok {
			s.logger.Printf("ERROR: metadata for service %q has the entity ID %q of service %q", id, metadata.EntityID, other)
			http.Error(w, http.StatusText(http.StatusConflict), http.StatusConflict)
			return
		}
	}

	// The entity ID the service had before, to unregister it if the new
	// metadata has a different one.
	previousEntityID, hadPrevious := s.storedServiceEntityID(id)

	err = s.Store.Put(fmt.Sprintf("/services/%s", id), &service)
	if err != nil {
		s.logger.Printf("ERROR: %s", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	s.idpConfigMu.Lock()
	s.setService(id, &service.Metadata)
	if hadPrevious && previousEntityID != service.Metadata.EntityID {
		s.refreshServiceProvider(previousEntityID)
	}
	s.idpConfigMu.Unlock()

	w.WriteHeader(http.StatusNoContent)
}

// HandleDeleteService handles the `DELETE /services/:id` request.
//
// The service provider stops being accepted, unless another stored service
// has the same entity ID.
func (s *Server) HandleDeleteService(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.servicesMu.Lock()
	defer s.servicesMu.Unlock()

	service := Service{}
	err := s.Store.Get(fmt.Sprintf("/services/%s", id), &service)
	if err != nil {
		s.storeError(w, err)
		return
	}

	if err := s.Store.Delete(fmt.Sprintf("/services/%s", id)); err != nil {
		s.storeError(w, err)
		return
	}

	s.idpConfigMu.Lock()
	entityIDs := []string{service.Metadata.EntityID}
	if registered, ok := s.services[id]; ok && registered.EntityID != service.Metadata.EntityID {
		entityIDs = append(entityIDs, registered.EntityID)
	}
	delete(s.services, id)
	for _, entityID := range entityIDs {
		s.refreshServiceProvider(entityID)
	}
	s.idpConfigMu.Unlock()

	w.WriteHeader(http.StatusNoContent)
}

// storedServiceEntityID returns the entity ID of the service stored as id,
// if there is one. The caller must hold servicesMu.
func (s *Server) storedServiceEntityID(id string) (string, bool) {
	s.idpConfigMu.RLock()
	registered, ok := s.services[id]
	s.idpConfigMu.RUnlock()
	if ok {
		return registered.EntityID, true
	}
	service := Service{}
	if err := s.Store.Get(fmt.Sprintf("/services/%s", id), &service); err != nil {
		return "", false
	}
	return service.Metadata.EntityID, true
}

// serviceWithEntityID returns the ID of a service other than id whose
// entity ID is entityID, if there is one: the first in order when there are
// several.
func (s *Server) serviceWithEntityID(entityID, id string) (string, bool) {
	s.idpConfigMu.RLock()
	defer s.idpConfigMu.RUnlock()
	other, found := "", false
	for otherID, metadata := range s.services {
		if otherID != id && metadata.EntityID == entityID && (!found || otherID < other) {
			other, found = otherID, true
		}
	}
	return other, found
}

// setService registers metadata as the service stored as id. The caller
// must hold idpConfigMu for writing.
func (s *Server) setService(id string, metadata *saml.EntityDescriptor) {
	if s.services == nil {
		s.services = map[string]*saml.EntityDescriptor{}
	}
	if s.serviceProviders == nil {
		s.serviceProviders = map[string]*saml.EntityDescriptor{}
	}
	s.services[id] = metadata
	s.serviceProviders[metadata.EntityID] = metadata
}

// refreshServiceProvider makes serviceProviders accept entityID with the
// metadata of a stored service that has that entity ID, or stop accepting
// it if none has. The caller must hold idpConfigMu for writing.
func (s *Server) refreshServiceProvider(entityID string) {
	ids := make([]string, 0, len(s.services))
	for id, metadata := range s.services {
		if metadata.EntityID == entityID {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		delete(s.serviceProviders, entityID)
		return
	}
	// Pick one deterministically when several services share the entity ID.
	sort.Strings(ids)
	s.serviceProviders[entityID] = s.services[ids[0]]
}

// initializeServices reads all the stored services and initializes the underlying
// identity provider to accept them.
func (s *Server) initializeServices() error {
	serviceNames, err := s.Store.List("/services/")
	if err != nil {
		return err
	}
	for _, serviceName := range serviceNames {
		service := Service{}
		if err := s.Store.Get(fmt.Sprintf("/services/%s", serviceName), &service); err != nil {
			return err
		}

		s.idpConfigMu.Lock()
		s.setService(serviceName, &service.Metadata)
		s.idpConfigMu.Unlock()
	}
	return nil
}
