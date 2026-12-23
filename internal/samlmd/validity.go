package samlmd

import (
	"encoding/xml"
	"fmt"
	"time"

	"github.com/crewjam/saml"
)

// Roles returns the role descriptors of an entity whose validity a caller
// relies on, besides the entity's own.
type Roles func(md *saml.EntityDescriptor) []*saml.RoleDescriptor

// IDPRoles are the roles of an identity provider whose expiry a
// saml.ServiceProvider with RejectExpiredIDPMetadata checks: its
// IDPSSODescriptors and AttributeAuthorityDescriptors.
func IDPRoles(md *saml.EntityDescriptor) []*saml.RoleDescriptor {
	roles := make([]*saml.RoleDescriptor, 0, len(md.IDPSSODescriptors)+len(md.AttributeAuthorityDescriptors))
	for i := range md.IDPSSODescriptors {
		roles = append(roles, &md.IDPSSODescriptors[i].RoleDescriptor)
	}
	for i := range md.AttributeAuthorityDescriptors {
		roles = append(roles, &md.AttributeAuthorityDescriptors[i].RoleDescriptor)
	}
	return roles
}

// SPRoles are the roles of a service provider: its SPSSODescriptors.
func SPRoles(md *saml.EntityDescriptor) []*saml.RoleDescriptor {
	roles := make([]*saml.RoleDescriptor, 0, len(md.SPSSODescriptors))
	for i := range md.SPSSODescriptors {
		roles = append(roles, &md.SPSSODescriptors[i].RoleDescriptor)
	}
	return roles
}

// Validity returns the earliest validUntil and the shortest cacheDuration
// (saml-metadata §2.2.1) of md and of its roles. Each is zero if none sets
// one. md carries those of the EntitiesDescriptors around it if it came
// from Parse, ParseByEntityID or Entities.
func Validity(md *saml.EntityDescriptor, roles Roles) (validUntil time.Time, cacheDuration time.Duration) {
	validUntil, cacheDuration = md.ValidUntil, md.CacheDuration
	for _, role := range roles(md) {
		if role.ValidUntil != nil && !role.ValidUntil.IsZero() && (validUntil.IsZero() || role.ValidUntil.Before(validUntil)) {
			validUntil = *role.ValidUntil
		}
		if role.CacheDuration > 0 && (cacheDuration <= 0 || role.CacheDuration < cacheDuration) {
			cacheDuration = role.CacheDuration
		}
	}
	return validUntil, cacheDuration
}

// Expired returns an error that matches saml.ErrExpired if the validUntil
// of md or of one of its roles has passed at now.
func Expired(md *saml.EntityDescriptor, roles Roles, now time.Time) error {
	if validUntil, _ := Validity(md, roles); !validUntil.IsZero() && !now.Before(validUntil) {
		return fmt.Errorf("metadata for %q expired at %s: %w", md.EntityID, validUntil.UTC().Format(time.RFC3339), saml.ErrExpired)
	}
	return nil
}

// zeroCacheDuration reports whether the metadata in data sets a
// cacheDuration of zero on the entity with entityID, on one of its roles or
// on an EntitiesDescriptor around it. The saml types do not tell that from
// an absent cacheDuration, so Validity cannot.
func zeroCacheDuration(data []byte, entityID string, roles Roles) bool {
	var root cachePolicy
	return xml.Unmarshal(data, &root) == nil && root.zeroFor(entityID, roles, false)
}

// cachePolicy is the cacheDuration of an EntitiesDescriptor, an
// EntityDescriptor or a role, and of the elements in it.
type cachePolicy struct {
	EntityID      unqualifiedAttr `xml:"entityID,attr"`
	CacheDuration unqualifiedAttr `xml:"cacheDuration,attr"`

	EntitiesDescriptors []cachePolicy `xml:"urn:oasis:names:tc:SAML:2.0:metadata EntitiesDescriptor"`
	EntityDescriptors   []cachePolicy `xml:"urn:oasis:names:tc:SAML:2.0:metadata EntityDescriptor"`

	IDPSSODescriptors             []cachePolicy `xml:"urn:oasis:names:tc:SAML:2.0:metadata IDPSSODescriptor"`
	AttributeAuthorityDescriptors []cachePolicy `xml:"urn:oasis:names:tc:SAML:2.0:metadata AttributeAuthorityDescriptor"`
	SPSSODescriptors              []cachePolicy `xml:"urn:oasis:names:tc:SAML:2.0:metadata SPSSODescriptor"`
}

// unqualifiedAttr is the value of an attribute that is in no namespace.
type unqualifiedAttr string

// UnmarshalXMLAttr implements xml.UnmarshalerAttr. It is also called for an
// attribute with the same local name in a namespace, which it ignores.
func (a *unqualifiedAttr) UnmarshalXMLAttr(attr xml.Attr) error {
	if attr.Name.Space == "" {
		*a = unqualifiedAttr(attr.Value)
	}
	return nil
}

// zero reports whether p's own cacheDuration is set, to zero.
func (p *cachePolicy) zero() bool {
	var d saml.Duration
	return p.CacheDuration != "" && d.UnmarshalText([]byte(p.CacheDuration)) == nil && d == 0
}

// zeroFor reports whether a cacheDuration of zero applies to the entity
// with entityID, if it is p or in p. outer is whether an element around p
// sets one.
func (p *cachePolicy) zeroFor(entityID string, roles Roles, outer bool) bool {
	zero := outer || p.zero()
	if string(p.EntityID) == entityID {
		return zero || p.zeroRole(roles)
	}
	for _, children := range [][]cachePolicy{p.EntityDescriptors, p.EntitiesDescriptors} {
		for i := range children {
			if children[i].zeroFor(entityID, roles, zero) {
				return true
			}
		}
	}
	return false
}

// zeroRole reports whether one of the roles of the entity p has a
// cacheDuration of zero.
func (p *cachePolicy) zeroRole(roles Roles) bool {
	// An entity with only the roles that do, for roles to choose from.
	var md saml.EntityDescriptor
	for i := range p.IDPSSODescriptors {
		if p.IDPSSODescriptors[i].zero() {
			md.IDPSSODescriptors = append(md.IDPSSODescriptors, saml.IDPSSODescriptor{})
		}
	}
	for i := range p.AttributeAuthorityDescriptors {
		if p.AttributeAuthorityDescriptors[i].zero() {
			md.AttributeAuthorityDescriptors = append(md.AttributeAuthorityDescriptors, saml.AttributeAuthorityDescriptor{})
		}
	}
	for i := range p.SPSSODescriptors {
		if p.SPSSODescriptors[i].zero() {
			md.SPSSODescriptors = append(md.SPSSODescriptors, saml.SPSSODescriptor{})
		}
	}
	return len(roles(&md)) > 0
}
