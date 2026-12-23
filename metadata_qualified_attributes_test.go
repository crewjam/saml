package saml

import (
	"encoding/xml"
	"testing"
	"time"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// The metadata schema lets most elements carry attributes of other
// namespaces (saml-metadata-2.0-os §2.3.2, for one). encoding/xml matches an
// attribute field by local name alone, the last match winning, so x:entityID
// would replace the entityID and one member of a signed aggregate would be
// taken for another. Only the unqualified attributes are read.
func TestMetadataIgnoresQualifiedAttributes(t *testing.T) {
	const (
		later    = `x:validUntil="2099-01-01T00:00:00Z" x:cacheDuration="PT1H"`
		protocol = `protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" x:protocolSupportEnumeration="urn:example:other" ` + later
	)
	entity := func(children string) string {
		return `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"` +
			` xmlns:x="urn:example:extension" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"` +
			` xmlns:t="urn:example:types" xmlns:ID="urn:example:id"` +
			` entityID="https://member.example.net/idp" x:entityID="https://idp.example.org/idp"` +
			` validUntil="2030-01-01T00:00:00Z" ` + later + `>` + children + `</EntityDescriptor>`
	}
	checkRole := func(t *testing.T, rd RoleDescriptor) {
		t.Helper()
		assert.Check(t, is.Equal(rd.ProtocolSupportEnumeration, "urn:oasis:names:tc:SAML:2.0:protocol"))
		assert.Check(t, rd.ValidUntil == nil)
		assert.Check(t, is.Equal(rd.CacheDuration, time.Duration(0)))
	}

	for _, tc := range []struct {
		name     string
		children string
		check    func(t *testing.T, ed EntityDescriptor)
	}{
		{
			name: "EntityDescriptor",
			check: func(t *testing.T, ed EntityDescriptor) {
				// xmlns:ID is a namespace declaration, not the ID.
				assert.Check(t, is.Equal(ed.ID, ""))
				assert.Check(t, ed.ValidUntil.Equal(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)))
				assert.Check(t, is.Equal(ed.CacheDuration, time.Duration(0)))
			},
		},
		{
			// xsi:type is still read, and its prefix resolved with the
			// declarations of the EntityDescriptor.
			name:     "RoleDescriptor",
			children: `<RoleDescriptor xsi:type="t:Custom" ` + protocol + `/>`,
			check: func(t *testing.T, ed EntityDescriptor) {
				assert.Assert(t, is.Len(ed.RoleDescriptors, 1))
				checkRole(t, ed.RoleDescriptors[0])
				assert.Check(t, is.Equal(ed.RoleDescriptors[0].XSIType, xml.Name{Space: "urn:example:types", Local: "Custom"}))
			},
		},
		{
			name: "IDPSSODescriptor",
			children: `<IDPSSODescriptor ` + protocol + ` x:WantAuthnRequestsSigned="true">` +
				`<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"` +
				` Location="https://member.example.net/sso" x:Location="https://idp.example.org/sso"` +
				` x:Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" x:ResponseLocation="https://idp.example.org/slo"/>` +
				`</IDPSSODescriptor>`,
			check: func(t *testing.T, ed EntityDescriptor) {
				assert.Assert(t, is.Len(ed.IDPSSODescriptors, 1))
				idp := ed.IDPSSODescriptors[0]
				checkRole(t, idp.RoleDescriptor)
				assert.Check(t, idp.WantAuthnRequestsSigned == nil)
				assert.Assert(t, is.Len(idp.SingleSignOnServices, 1))
				assert.Check(t, is.DeepEqual(idp.SingleSignOnServices[0], Endpoint{
					Binding:  HTTPRedirectBinding,
					Location: "https://member.example.net/sso",
				}))
			},
		},
		{
			name: "SPSSODescriptor",
			children: `<SPSSODescriptor ` + protocol + ` x:AuthnRequestsSigned="true" x:WantAssertionsSigned="true">` +
				`<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"` +
				` Location="https://member.example.net/acs" x:Location="https://sp.example.org/acs"` +
				` index="1" x:index="0" x:isDefault="true"/>` +
				`<AttributeConsumingService index="2" x:index="0" x:isDefault="true">` +
				`<ServiceName xml:lang="en">service</ServiceName></AttributeConsumingService>` +
				`</SPSSODescriptor>`,
			check: func(t *testing.T, ed EntityDescriptor) {
				assert.Assert(t, is.Len(ed.SPSSODescriptors, 1))
				sp := ed.SPSSODescriptors[0]
				checkRole(t, sp.RoleDescriptor)
				assert.Check(t, sp.AuthnRequestsSigned == nil)
				assert.Check(t, sp.WantAssertionsSigned == nil)
				assert.Assert(t, is.Len(sp.AssertionConsumerServices, 1))
				assert.Check(t, is.DeepEqual(sp.AssertionConsumerServices[0], IndexedEndpoint{
					Binding:  HTTPPostBinding,
					Location: "https://member.example.net/acs",
					Index:    1,
				}))
				assert.Assert(t, is.Len(sp.AttributeConsumingServices, 1))
				assert.Check(t, is.Equal(sp.AttributeConsumingServices[0].Index, 2))
				assert.Check(t, sp.AttributeConsumingServices[0].IsDefault == nil)
				// xml:lang belongs to a type that reads it by namespace.
				assert.Check(t, is.DeepEqual(sp.AttributeConsumingServices[0].ServiceNames, []LocalizedName{{Lang: "en", Value: "service"}}))
			},
		},
		{
			name:     "AuthnAuthorityDescriptor",
			children: `<AuthnAuthorityDescriptor ` + protocol + `/>`,
			check: func(t *testing.T, ed EntityDescriptor) {
				assert.Assert(t, is.Len(ed.AuthnAuthorityDescriptors, 1))
				checkRole(t, ed.AuthnAuthorityDescriptors[0].RoleDescriptor)
			},
		},
		{
			name:     "AttributeAuthorityDescriptor",
			children: `<AttributeAuthorityDescriptor ` + protocol + `/>`,
			check: func(t *testing.T, ed EntityDescriptor) {
				assert.Assert(t, is.Len(ed.AttributeAuthorityDescriptors, 1))
				checkRole(t, ed.AttributeAuthorityDescriptors[0].RoleDescriptor)
			},
		},
		{
			name:     "PDPDescriptor",
			children: `<PDPDescriptor ` + protocol + `/>`,
			check: func(t *testing.T, ed EntityDescriptor) {
				assert.Assert(t, is.Len(ed.PDPDescriptors, 1))
				checkRole(t, ed.PDPDescriptors[0].RoleDescriptor)
			},
		},
		{
			name: "AffiliationDescriptor",
			children: `<AffiliationDescriptor affiliationOwnerID="https://member.example.net/idp"` +
				` x:affiliationOwnerID="https://idp.example.org/idp" ` + later + `/>`,
			check: func(t *testing.T, ed EntityDescriptor) {
				assert.Assert(t, ed.AffiliationDescriptor != nil)
				assert.Check(t, is.Equal(ed.AffiliationDescriptor.AffiliationOwnerID, "https://member.example.net/idp"))
				assert.Check(t, ed.AffiliationDescriptor.ValidUntil.IsZero())
				assert.Check(t, is.Equal(ed.AffiliationDescriptor.CacheDuration, time.Duration(0)))
			},
		},
		{
			// An extension element this package does not model keeps its
			// qualified attributes.
			name:     "Extensions",
			children: `<Extensions><x:Info x:level="1"/></Extensions>`,
			check: func(t *testing.T, ed EntityDescriptor) {
				assert.Assert(t, ed.Extensions != nil)
				assert.Assert(t, is.Len(ed.Extensions.Other, 1))
				assert.Check(t, is.DeepEqual(ed.Extensions.Other[0].Attrs, []xml.Attr{
					{Name: xml.Name{Space: "urn:example:extension", Local: "level"}, Value: "1"},
				}))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ed EntityDescriptor
			assert.NilError(t, xml.Unmarshal([]byte(entity(tc.children)), &ed))
			assert.Check(t, is.Equal(ed.EntityID, "https://member.example.net/idp"))
			tc.check(t, ed)
		})

		t.Run(tc.name+" in an EntitiesDescriptor", func(t *testing.T) {
			aggregate := `<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"` +
				` xmlns:x="urn:example:extension" Name="urn:example:federation" x:Name="urn:example:other"` +
				` x:ID="id" ` + later + `>` + entity(tc.children) + `</md:EntitiesDescriptor>`
			var eds EntitiesDescriptor
			assert.NilError(t, xml.Unmarshal([]byte(aggregate), &eds))
			assert.Assert(t, eds.Name != nil)
			assert.Check(t, is.Equal(*eds.Name, "urn:example:federation"))
			assert.Check(t, eds.ID == nil)
			assert.Check(t, eds.ValidUntil == nil)
			assert.Check(t, eds.CacheDuration == nil)
			assert.Assert(t, is.Len(eds.EntityDescriptors, 1))
			assert.Check(t, is.Equal(eds.EntityDescriptors[0].EntityID, "https://member.example.net/idp"))
			tc.check(t, eds.EntityDescriptors[0])
		})
	}
}
