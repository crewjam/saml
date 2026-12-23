package samlidp

import (
	"crypto/x509"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/crewjam/saml/internal/samlmd"
	"github.com/crewjam/saml/internal/xmlroundtrip"

	"github.com/crewjam/saml"
)

// storeError answers a request whose Store operation failed with err: 404
// Not Found if the item does not exist (ErrNotFound), otherwise 500
// Internal Server Error, logging err.
func (s *Server) storeError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrNotFound) {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}
	s.logger.Printf("ERROR: %s", err)
	http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
}

func randomBytes(n int) []byte {
	rv := make([]byte, n)
	if _, err := io.ReadFull(saml.RandReader, rv); err != nil { //nolint:staticcheck // samlsp and samlidp still read the deprecated global
		panic(err)
	}
	return rv
}

// MaxServiceMetadataSize is the size in bytes of the largest service
// provider metadata document the service endpoints read. A larger request
// body is refused rather than read into memory in full.
var MaxServiceMetadataSize int64 = 10 << 20

// getSPMetadata reads service provider metadata from r: an EntityDescriptor,
// or an EntitiesDescriptor holding exactly one entity with an
// SPSSODescriptor. With several, it cannot tell which one is meant.
func getSPMetadata(r io.Reader) (*saml.EntityDescriptor, error) {
	data, err := readSPMetadata(r)
	if err != nil {
		return nil, err
	}
	return parseSPMetadata(data)
}

// readSPMetadata reads a metadata document from r, at most
// MaxServiceMetadataSize bytes.
func readSPMetadata(r io.Reader) ([]byte, error) {
	limit := MaxServiceMetadataSize
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("metadata is larger than %d bytes (MaxServiceMetadataSize)", limit)
	}
	return data, nil
}

// verifiedSPMetadata parses the metadata document data as getSPMetadata
// does, except that when certs is not empty the root element of the metadata
// must carry a valid enveloped XML signature made with one of certs, and only
// the content the signature covers is parsed (see
// saml.VerifyMetadataSignature). Unsigned metadata is then refused, and so is
// metadata whose validUntil, or that of its SPSSODescriptor or of an
// EntitiesDescriptor around it, has passed at now: the signature of an old
// copy still verifies, and it must not replace the current metadata.
//
// It also returns the document it parsed: data, or, when certs is not empty,
// the content of data that the signature covers. That document, not data, is
// the one to keep: data can hold more than was verified.
func verifiedSPMetadata(data []byte, certs []*x509.Certificate, now time.Time) (*saml.EntityDescriptor, []byte, error) {
	if len(certs) == 0 {
		metadata, err := parseSPMetadata(data)
		if err != nil {
			return nil, nil, err
		}
		return metadata, data, nil
	}
	signed, err := saml.VerifyMetadataSignature(data, certs)
	if err != nil {
		return nil, nil, err
	}
	metadata, err := parseSPMetadata(signed)
	if err != nil {
		return nil, nil, err
	}
	if err := samlmd.Expired(metadata, samlmd.SPRoles, now); err != nil {
		return nil, nil, err
	}
	return metadata, signed, nil
}

// parseSPMetadata parses the metadata document data as getSPMetadata does,
// without checking any signature.
func parseSPMetadata(data []byte) (*saml.EntityDescriptor, error) {
	if err := xmlroundtrip.Validate(data); err != nil {
		return nil, err
	}

	spMetadata := &saml.EntityDescriptor{}
	if err := xml.Unmarshal(data, spMetadata); err != nil {
		if err.Error() != "expected element type <EntityDescriptor> but have <EntitiesDescriptor>" {
			return nil, err
		}
		// Each entity inherits the validUntil of the aggregates around it.
		entities, err := samlmd.Entities(data)
		if err != nil {
			return nil, err
		}
		sps := spEntities(entities)
		switch len(sps) {
		case 0:
			return nil, errors.New("metadata contained no service provider metadata")
		case 1:
			return sps[0], nil
		default:
			return nil, fmt.Errorf("metadata holds %d entities with an SPSSODescriptor; register them one at a time", len(sps))
		}
	}
	return spMetadata, nil
}

// spEntities returns the entities that have an SPSSODescriptor.
func spEntities(entities []*saml.EntityDescriptor) []*saml.EntityDescriptor {
	var rv []*saml.EntityDescriptor
	for _, entity := range entities {
		if len(entity.SPSSODescriptors) > 0 {
			rv = append(rv, entity)
		}
	}
	return rv
}
