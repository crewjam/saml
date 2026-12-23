package saml

import (
	"crypto/sha1" //nolint:gosec // G505: SHA-1 is how saml-bindings §3.6.4 defines the SourceID
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// artifactTypeCode4 is the TypeCode of the only artifact format SAML 2.0
// defines (saml-bindings-2.0-os §3.6.4.1).
const artifactTypeCode4 = 0x0004

// artifactType4Length is the length of a decoded type 0x0004 artifact: a
// 2-byte TypeCode, a 2-byte EndpointIndex, a 20-byte SourceID and a 20-byte
// MessageHandle.
const artifactType4Length = 2 + 2 + 20 + 20

// artifactReplayKeyPrefix is prepended to the key an artifact is recorded
// under in an AssertionReplayCache. Like logoutRequestReplayKeyPrefix, it
// keeps artifacts apart from assertion IDs, which contain no colon.
const artifactReplayKeyPrefix = "Artifact:"

// artifactReplayRetention is the least time the record of a resolved
// artifact is kept. An artifact carries no time: how long it stays
// resolvable is for the IdP alone to decide, and the IdP may build the
// Response only at the moment the artifact is resolved. So neither the issue
// delay nor the times in the Response tell when the artifact can no longer
// be used. IdPs keep an artifact for a few minutes at most (x/samlidp/idpartifact
// for two), so the record outlasts it.
const artifactReplayRetention = 10 * time.Minute

// maxArtifactLength is the longest SAMLart value, in bytes, that checkArtifact
// accepts. A type 0x0004 artifact is 60 characters of base64; the bound
// leaves room for other formats while keeping an attacker from filling the
// ReplayCache with large keys, or sending large ArtifactResolve requests to
// the IdP, before anything about the request is authenticated.
const maxArtifactLength = 256

// samlArtifact is a decoded type 0x0004 SAML artifact
// (saml-bindings-2.0-os §3.6.4).
type samlArtifact struct {
	EndpointIndex uint16
	SourceID      [20]byte
	MessageHandle [20]byte
}

// decodeArtifact decodes the base64 SAMLart value s as a type 0x0004
// artifact. The error matches ErrMalformedMessage when s is not base64 of
// 44 bytes, and ErrUnsupported when its TypeCode is not 0x0004.
func decodeArtifact(s string) (*samlArtifact, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, classify(fmt.Errorf("artifact is not valid base64: %w", err), ErrMalformedMessage)
	}
	if len(raw) < 2 {
		return nil, classify(fmt.Errorf("artifact is %d bytes long, too short for a TypeCode", len(raw)), ErrMalformedMessage)
	}
	if typeCode := binary.BigEndian.Uint16(raw[0:2]); typeCode != artifactTypeCode4 {
		return nil, classify(fmt.Errorf("artifact has TypeCode 0x%04x, only 0x0004 is supported", typeCode), ErrUnsupported)
	}
	if len(raw) != artifactType4Length {
		return nil, classify(fmt.Errorf("type 0x0004 artifact is %d bytes long, expected %d", len(raw), artifactType4Length), ErrMalformedMessage)
	}
	a := &samlArtifact{EndpointIndex: binary.BigEndian.Uint16(raw[2:4])}
	copy(a.SourceID[:], raw[4:24])
	copy(a.MessageHandle[:], raw[24:44])
	return a, nil
}

// artifactSourceID returns the SourceID an IdP with entityID puts in its
// artifacts: the SHA-1 hash of its entity ID (saml-bindings-2.0-os §3.6.4.1).
func artifactSourceID(entityID string) [20]byte {
	return sha1.Sum([]byte(entityID)) //nolint:gosec // G401: mandated by saml-bindings §3.6.4.1
}

// artifactResolutionLocation returns the location of the IdP's SOAP
// ArtifactResolutionService for artifact. When artifact is a decoded type
// 0x0004 artifact and an indexed SOAP ArtifactResolutionService of the IdP
// metadata has its EndpointIndex, that endpoint is used
// (saml-bindings-2.0-os §3.6.4.1, §3.6.5.2). Otherwise it is the first
// SOAP ArtifactResolutionService, as GetArtifactBindingLocation returns.
func (sp *ServiceProvider) artifactResolutionLocation(artifact *samlArtifact) string {
	if artifact != nil && sp.IDPMetadata != nil {
		for _, idpSSODescriptor := range sp.IDPMetadata.IDPSSODescriptors {
			for _, ars := range idpSSODescriptor.SSODescriptor.ArtifactResolutionServices {
				if ars.Binding == SOAPBinding && ars.Index == int(artifact.EndpointIndex) {
					return ars.Location
				}
			}
		}
	}
	if location := sp.GetArtifactBindingLocation(SOAPBinding); location != "" {
		return location
	}
	if sp.IDPMetadata != nil {
		for _, idpSSODescriptor := range sp.IDPMetadata.IDPSSODescriptors {
			for _, ars := range idpSSODescriptor.SSODescriptor.ArtifactResolutionServices {
				if ars.Binding == SOAPBinding {
					return ars.Location
				}
			}
		}
	}
	return ""
}

// checkArtifact decodes the SAMLart value artifactID and checks it against
// the IdP metadata. It returns the decoded artifact, or nil when
// artifactID is not a type 0x0004 artifact and RequireStandardArtifacts is
// false. Whatever RequireStandardArtifacts says, an artifact longer than
// maxArtifactLength or with bytes outside printable ASCII is refused.
func (sp *ServiceProvider) checkArtifact(artifactID string) (*samlArtifact, error) {
	if len(artifactID) > maxArtifactLength {
		return nil, classify(fmt.Errorf("artifact is %d bytes long, longer than %d", len(artifactID), maxArtifactLength), ErrMalformedMessage)
	}
	for i := 0; i < len(artifactID); i++ {
		if c := artifactID[i]; c <= ' ' || c > '~' {
			return nil, classify(fmt.Errorf("artifact contains the byte 0x%02x, which is not printable ASCII", c), ErrMalformedMessage)
		}
	}
	artifact, err := decodeArtifact(artifactID)
	if err != nil {
		if sp.RequireStandardArtifacts {
			return nil, err
		}
		return nil, nil
	}
	if sp.RequireStandardArtifacts {
		if sp.IDPMetadata == nil || sp.IDPMetadata.EntityID == "" {
			return nil, classify(errors.New("cannot check the artifact SourceID: the IdP metadata has no entityID"), ErrMissingElement)
		}
		want := artifactSourceID(sp.IDPMetadata.EntityID)
		if subtle.ConstantTimeCompare(want[:], artifact.SourceID[:]) != 1 {
			return nil, classify(fmt.Errorf("artifact SourceID %x is not the SHA-1 hash of the IdP entityID %q", artifact.SourceID, sp.IDPMetadata.EntityID), ErrIssuerMismatch)
		}
	}
	return artifact, nil
}

// artifactReplayKey returns the key under which consumeArtifact records the
// SAMLart value artifactID, resolved by the IdP whose entity ID is
// idpEntityID.
//
// An IdP finds the message by the MessageHandle of a type 0x0004 artifact,
// and may read the rest of it leniently. So the key has the MessageHandle
// and the SourceID of that IdP, not the one in the artifact, and the
// artifact is decoded here as leniently as an IdP might: with or without
// padding, in either base64 alphabet, skipping other characters and
// ignoring what follows the MessageHandle. Any other artifact is of a
// format this package does not know, and its key has its value, without
// padding.
func artifactReplayKey(artifactID, idpEntityID string) string {
	raw := decodeBase64Leniently(artifactID)
	if len(raw) < artifactType4Length || binary.BigEndian.Uint16(raw[0:2]) != artifactTypeCode4 {
		return artifactReplayKeyPrefix + "raw:" + strings.TrimRight(artifactID, "=")
	}
	sourceID := artifactSourceID(idpEntityID)
	return artifactReplayKeyPrefix + hex.EncodeToString(sourceID[:]) + ":" + hex.EncodeToString(raw[24:44])
}

// decodeBase64Leniently decodes the characters of s that are in the
// standard or the URL-safe base64 alphabet, and ignores all others.
func decodeBase64Leniently(s string) []byte {
	digits := strings.Map(func(c rune) rune {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '+', c == '/':
			return c
		case c == '-':
			return '+'
		case c == '_':
			return '/'
		}
		return -1
	}, s)
	if len(digits)%4 == 1 {
		digits = digits[:len(digits)-1] // one digit is not a whole byte
	}
	raw, _ := base64.RawStdEncoding.DecodeString(digits) // digits has nothing that can fail
	return raw
}

// consumeArtifact records the artifact in the ReplayCache, if one is set,
// refusing it if it was recorded before (see artifactReplayKey). The record
// is kept for artifactReplayRetention, or for the issue delay (see
// maxIssueDelay) if that is longer: the issue delay does not say how long
// the IdP goes on resolving the artifact, and the record must not lapse
// before the IdP stops.
// It is called only once the artifact has resolved to a verified Response,
// because anyone can make a SAMLart with the right SourceID.
func (sp *ServiceProvider) consumeArtifact(artifactID string) error {
	if sp.ReplayCache == nil {
		return nil
	}
	var idpEntityID string
	if sp.IDPMetadata != nil {
		idpEntityID = sp.IDPMetadata.EntityID
	}
	key := artifactReplayKey(artifactID, idpEntityID)
	if err := sp.ReplayCache.Consume(key, sp.now().Add(max(artifactReplayRetention, sp.maxIssueDelay()))); err != nil {
		return fmt.Errorf("artifact: %w", err)
	}
	return nil
}
