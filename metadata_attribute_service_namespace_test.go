package saml

import (
	"encoding/xml"
	"strings"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
	"gotest.tools/v3/golden"
)

// Only an element of the metadata namespace is an AttributeConsumingService
// or a RequestedAttribute (saml-metadata §2.4.4.1, §2.4.4.2). A look-alike
// with the same local name in some other namespace, or in no namespace,
// must not become a service that an AttributeConsumingServiceIndex selects
// or that is taken as the default, and must not request any attribute:
// whoever reads the metadata with a namespace-aware parser, for instance
// the federation that vetted and signed it, never saw such a request.
func TestAttributeConsumingServiceIgnoresForeignNamespace(t *testing.T) {
	fixture := string(golden.Get(t, "TestCanParseMetadata_metadata.xml"))
	services := func(t *testing.T, doc string) []AttributeConsumingService {
		t.Helper()
		var ed EntityDescriptor
		assert.NilError(t, xml.Unmarshal([]byte(doc), &ed))
		assert.Assert(t, is.Len(ed.SPSSODescriptors, 1))
		return ed.SPSSODescriptors[0].AttributeConsumingServices
	}
	want := services(t, fixture)
	assert.Assert(t, is.Len(want, 1))
	assert.Assert(t, is.Len(want[0].RequestedAttributes, 4))

	const (
		firstAttribute = "<md:RequestedAttribute "
		endOfService   = "</md:AttributeConsumingService>"
		firstService   = "<md:AttributeConsumingService "
		endOfRole      = "</md:SPSSODescriptor>"
	)
	for _, tc := range []struct {
		name, before, insert string
	}{
		{"prefixed RequestedAttribute", endOfService,
			`<x:RequestedAttribute xmlns:x="urn:x" Name="groups"/>`},
		{"prefixed RequestedAttribute first", firstAttribute,
			`<x:RequestedAttribute xmlns:x="urn:x" Name="groups" isRequired="true"/>`},
		{"RequestedAttribute of a default namespace", endOfService,
			`<RequestedAttribute xmlns="urn:x" Name="groups"/>`},
		{"RequestedAttribute of no namespace", endOfService,
			`<RequestedAttribute Name="groups"/>`},
		{"prefixed AttributeConsumingService", endOfRole,
			`<x:AttributeConsumingService xmlns:x="urn:x" index="2"><md:RequestedAttribute Name="groups"/></x:AttributeConsumingService>`},
		{"prefixed default AttributeConsumingService first", firstService,
			`<x:AttributeConsumingService xmlns:x="urn:x" index="0" isDefault="true"><md:RequestedAttribute Name="groups"/></x:AttributeConsumingService>`},
		{"AttributeConsumingService of a default namespace", endOfRole,
			`<AttributeConsumingService xmlns="urn:x" index="2" isDefault="true"><md:RequestedAttribute Name="groups"/></AttributeConsumingService>`},
		{"AttributeConsumingService of no namespace", endOfRole,
			`<AttributeConsumingService index="2" isDefault="true"><md:RequestedAttribute Name="groups"/></AttributeConsumingService>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := strings.Replace(fixture, tc.before, tc.insert+tc.before, 1)
			assert.Assert(t, doc != fixture)
			assert.Check(t, is.DeepEqual(services(t, doc), want))
		})
	}

	// It is the namespace that counts, not the prefix: genuine elements
	// are still read whatever prefix, or default xmlns, binds them to it.
	got := services(t, strings.Replace(fixture, endOfService,
		`<m:RequestedAttribute xmlns:m="urn:oasis:names:tc:SAML:2.0:metadata" Name="groups"/>`+endOfService, 1))
	assert.Assert(t, is.Len(got, 1))
	assert.Assert(t, is.Len(got[0].RequestedAttributes, 5))
	assert.Check(t, is.Equal(got[0].RequestedAttributes[4].Name, "groups"))
	got = services(t, strings.Replace(fixture, endOfRole,
		`<AttributeConsumingService xmlns="urn:oasis:names:tc:SAML:2.0:metadata" index="2"><RequestedAttribute Name="groups"/></AttributeConsumingService>`+endOfRole, 1))
	assert.Assert(t, is.Len(got, 2))
	assert.Check(t, is.Equal(got[1].Index, 2))
	assert.Assert(t, is.Len(got[1].RequestedAttributes, 1))

	// Metadata marshalled by this package decodes to the same services.
	var ed EntityDescriptor
	assert.NilError(t, xml.Unmarshal([]byte(fixture), &ed))
	buf, err := xml.Marshal(ed)
	assert.NilError(t, err)
	assert.Check(t, is.DeepEqual(services(t, string(buf)), want))
}
