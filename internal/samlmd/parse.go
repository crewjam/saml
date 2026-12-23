// Package samlmd parses, checks, fetches and caches SAML metadata. It is
// shared by samlsp, x/samlsp and x/samlidp: Parse and ParseByEntityID
// pick an identity provider out of metadata, Entities lists every entity
// in it, Validity and Expired judge an entity by the roles a caller relies
// on, and Remote fetches and caches metadata from a URL.
package samlmd

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/internal/xmlroundtrip"
	"github.com/crewjam/saml/logger"
	"github.com/crewjam/saml/pkg/safehttp"
)

// MultipleIDPsError is returned by Parse for an aggregate that holds more
// than one entity with an IDPSSODescriptor.
type MultipleIDPsError struct{ N int }

func (e *MultipleIDPsError) Error() string {
	return fmt.Sprintf("metadata holds %d entities with an IDPSSODescriptor", e.N)
}

// StatusError is returned by Fetch for a response whose status is not
// 2xx.
type StatusError struct{ Code int }

func (e *StatusError) Error() string {
	return fmt.Sprintf("failed to fetch metadata: unexpected status code %d", e.Code)
}

// TooLargeError is returned by Fetch for a response larger than its limit.
type TooLargeError struct{ Limit int64 }

func (e *TooLargeError) Error() string {
	return fmt.Sprintf("failed to fetch metadata: response is larger than %d bytes", e.Limit)
}

// Parse returns the IdP entity in data: an EntityDescriptor, or the one
// entity with an IDPSSODescriptor in an EntitiesDescriptor, which inherits
// the validUntil and cacheDuration of the aggregates around it. It does not
// check signatures.
func Parse(data []byte) (*saml.EntityDescriptor, error) {
	if err := xmlroundtrip.Validate(data); err != nil {
		return nil, err
	}

	root, err := metadataRootElement(data)
	if err != nil {
		return nil, err
	}

	if root.Local != "EntitiesDescriptor" {
		entity := &saml.EntityDescriptor{}
		if err := xml.Unmarshal(data, entity); err != nil {
			return nil, err
		}
		return entity, nil
	}

	// Unmarshal the whole aggregate, so that malformed metadata is rejected
	// wherever the error is.
	entities := &saml.EntitiesDescriptor{}
	if err := xml.Unmarshal(data, entities); err != nil {
		return nil, err
	}
	if n := countIDPEntities(entities); n > 1 {
		return nil, &MultipleIDPsError{N: n}
	}
	// There is at most one IDP entity, so document order does not matter
	// and it can be found in the parsed aggregate.
	entity := findIDPEntity(entities, metadataValidity{})
	if entity == nil {
		return nil, errors.New("no entity found with IDPSSODescriptor")
	}
	return entity, nil
}

// ParseByEntityID returns the entity with entityID in data, an
// EntityDescriptor or an EntitiesDescriptor. It does not check signatures.
func ParseByEntityID(data []byte, entityID string) (*saml.EntityDescriptor, error) {
	if err := xmlroundtrip.Validate(data); err != nil {
		return nil, err
	}

	root, err := metadataRootElement(data)
	if err != nil {
		return nil, err
	}

	if root.Local == "EntitiesDescriptor" {
		entities := &saml.EntitiesDescriptor{}
		if err := xml.Unmarshal(data, entities); err != nil {
			return nil, err
		}
		if entity := findEntityByID(entities, entityID, metadataValidity{}); entity != nil {
			return entity, nil
		}
	} else {
		entity := &saml.EntityDescriptor{}
		if err := xml.Unmarshal(data, entity); err != nil {
			return nil, err
		}
		if entity.EntityID == entityID {
			return entity, nil
		}
	}
	return nil, fmt.Errorf("no entity found with entityID %q", entityID)
}

// Entities returns the entities in data: an EntityDescriptor, or those of
// an EntitiesDescriptor and of any EntitiesDescriptor nested in it, in
// document order of each level before the levels nested in it. Each
// entity of an aggregate is a copy that inherits the validUntil and
// cacheDuration of the aggregates around it (saml-metadata §4.3.1), as
// Parse's does. It does not check signatures.
func Entities(data []byte) ([]*saml.EntityDescriptor, error) {
	if err := xmlroundtrip.Validate(data); err != nil {
		return nil, err
	}
	root, err := metadataRootElement(data)
	if err != nil {
		return nil, err
	}
	if root.Local != "EntitiesDescriptor" {
		entity := &saml.EntityDescriptor{}
		if err := xml.Unmarshal(data, entity); err != nil {
			return nil, err
		}
		return []*saml.EntityDescriptor{entity}, nil
	}
	entities := &saml.EntitiesDescriptor{}
	if err := xml.Unmarshal(data, entities); err != nil {
		return nil, err
	}
	return appendEntities(nil, entities, metadataValidity{}), nil
}

func appendEntities(out []*saml.EntityDescriptor, entities *saml.EntitiesDescriptor, outer metadataValidity) []*saml.EntityDescriptor {
	validity := outer.narrow(entities.ValidUntil, entities.CacheDuration)
	for i := range entities.EntityDescriptors {
		entity := entities.EntityDescriptors[i]
		validity.applyTo(&entity)
		out = append(out, &entity)
	}
	for i := range entities.EntitiesDescriptors {
		out = appendEntities(out, &entities.EntitiesDescriptors[i], validity)
	}
	return out
}

func countIDPEntities(entities *saml.EntitiesDescriptor) int {
	n := 0
	for _, e := range entities.EntityDescriptors {
		if len(e.IDPSSODescriptors) > 0 {
			n++
		}
	}
	for i := range entities.EntitiesDescriptors {
		n += countIDPEntities(&entities.EntitiesDescriptors[i])
	}
	return n
}

func metadataRootElement(data []byte) (xml.Name, error) {
	decoder := xml.NewDecoder(bytes.NewReader(data))
	for {
		token, err := decoder.Token()
		if err != nil {
			return xml.Name{}, err
		}
		if start, ok := token.(xml.StartElement); ok {
			return start.Name, nil
		}
	}
}

func findEntityByID(entities *saml.EntitiesDescriptor, entityID string, outer metadataValidity) *saml.EntityDescriptor {
	validity := outer.narrow(entities.ValidUntil, entities.CacheDuration)
	for i := range entities.EntityDescriptors {
		if entities.EntityDescriptors[i].EntityID == entityID {
			// Copy the entity, so that it does not keep the rest of the
			// aggregate in memory.
			entity := entities.EntityDescriptors[i]
			validity.applyTo(&entity)
			return &entity
		}
	}
	for i := range entities.EntitiesDescriptors {
		if entity := findEntityByID(&entities.EntitiesDescriptors[i], entityID, validity); entity != nil {
			return entity
		}
	}
	return nil
}

func findIDPEntity(entities *saml.EntitiesDescriptor, outer metadataValidity) *saml.EntityDescriptor {
	validity := outer.narrow(entities.ValidUntil, entities.CacheDuration)
	for i := range entities.EntityDescriptors {
		if len(entities.EntityDescriptors[i].IDPSSODescriptors) > 0 {
			// Copy the entity, so that it does not keep the rest of the
			// aggregate in memory.
			entity := entities.EntityDescriptors[i]
			validity.applyTo(&entity)
			return &entity
		}
	}
	for i := range entities.EntitiesDescriptors {
		if entity := findIDPEntity(&entities.EntitiesDescriptors[i], validity); entity != nil {
			return entity
		}
	}
	return nil
}

// metadataValidity is the caching policy that enclosing EntitiesDescriptor
// elements impose on the entities in them: the earliest validUntil and the
// shortest cacheDuration among them, nil where none sets one.
type metadataValidity struct {
	validUntil    *time.Time
	cacheDuration *time.Duration
}

func (v metadataValidity) narrow(validUntil *time.Time, cacheDuration *time.Duration) metadataValidity {
	if validUntil != nil && !validUntil.IsZero() && (v.validUntil == nil || validUntil.Before(*v.validUntil)) {
		v.validUntil = validUntil
	}
	if cacheDuration != nil && *cacheDuration > 0 && (v.cacheDuration == nil || *cacheDuration < *v.cacheDuration) {
		v.cacheDuration = cacheDuration
	}
	return v
}

func (v metadataValidity) applyTo(entity *saml.EntityDescriptor) {
	if v.validUntil != nil && (entity.ValidUntil.IsZero() || v.validUntil.Before(entity.ValidUntil)) {
		entity.ValidUntil = *v.validUntil
	}
	if v.cacheDuration != nil && (entity.CacheDuration <= 0 || *v.cacheDuration < entity.CacheDuration) {
		entity.CacheDuration = *v.cacheDuration
	}
}

// defaultHTTPClient times out after two minutes, and connects only to
// public addresses (see package pkg/safehttp).
var defaultHTTPClient = safehttp.Client(2*time.Minute, nil)

// HasDotSegment reports whether identifier has a segment "." or ".." when
// it is split at "/" and "\". Such an identifier does not stay in one
// segment of a URL's path by being percent-encoded: many servers decode
// the path first and remove dot segments afterwards (RFC 3986 §5.2.4), and
// so read the URL as the name of a document outside the directory the
// identifier was appended to.
func HasDotSegment(identifier string) bool {
	isSeparator := func(r rune) bool { return r == '/' || r == '\\' }
	for _, segment := range strings.FieldsFunc(identifier, isSeparator) {
		if segment == "." || segment == ".." {
			return true
		}
	}
	return false
}

// Fetch returns the body of a GET of metadataURL, refusing a response that
// is not 2xx or is larger than limit bytes (a *TooLargeError). If
// httpClient is nil, a client with a two-minute timeout that connects only
// to public addresses is used. If accept is not empty, it is sent as the
// Accept header.
//
// Unless signed reports that the caller checks a signature on the metadata,
// a redirect from an https metadataURL to a URL that is not https is not
// followed, whatever the redirect policy of httpClient: it would let anyone
// on the network path supply the metadata.
func Fetch(ctx context.Context, httpClient *http.Client, metadataURL url.URL, limit int64, accept string, signed bool) ([]byte, error) {
	if httpClient == nil {
		httpClient = defaultHTTPClient
	}
	req, err := http.NewRequest("GET", metadataURL.String(), nil)
	if err != nil {
		return nil, err
	}
	req = req.WithContext(ctx)
	// The scheme of req.URL is the one the request is made with: parsing
	// lower-cased it, which metadataURL.Scheme need not be.
	if !signed && req.URL.Scheme == "https" {
		httpClient = httpsRedirectsOnly(httpClient)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			logger.DefaultLogger.Printf("Error while closing response body during fetch metadata: %v", err)
		}
	}()
	// Only a successful response holds the metadata: the body of a redirect
	// the client did not follow (or of any other status) is not it.
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, &StatusError{Code: resp.StatusCode}
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, &TooLargeError{Limit: limit}
	}
	return data, nil
}

// httpsRedirectsOnly returns a copy of c whose redirect policy also refuses
// to follow a redirect to a URL that is not https.
func httpsRedirectsOnly(c *http.Client) *http.Client {
	httpsOnly := *c
	next := c.CheckRedirect
	httpsOnly.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return fmt.Errorf("refusing to follow a redirect to %q: not an https URL, and the metadata's signature is not checked", req.URL.Redacted())
		}
		if next != nil {
			return next(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &httpsOnly
}
