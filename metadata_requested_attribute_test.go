package saml

import (
	"encoding/xml"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// A RequestedAttribute that lists AttributeValues asks only for those
// values, and one that lists none asks for all of them (saml-metadata
// §2.4.4.2). encoding/xml drops a child element that no field names, so
// an AttributeValue that was not in the assertion namespace turned a
// request for one value into a request for every value. Any child other
// than saml:AttributeValue (saml-core §2.7.3.1) must be an error.
func TestRequestedAttributeRefusesUnknownChildren(t *testing.T) {
	const open = `<RequestedAttribute xmlns="urn:oasis:names:tc:SAML:2.0:metadata" ` +
		`xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Name="groups" isRequired="true">`
	for _, tc := range []struct {
		name, body, wantErr string
		want                []string
	}{
		{name: "no values"},
		{
			name: "prefixed values",
			body: `<saml:AttributeValue>wiki-users</saml:AttributeValue><saml:AttributeValue>staff</saml:AttributeValue>`,
			want: []string{"wiki-users", "staff"},
		},
		{
			name: "default namespace declared on the value",
			body: `<AttributeValue xmlns="urn:oasis:names:tc:SAML:2.0:assertion">wiki-users</AttributeValue>`,
			want: []string{"wiki-users"},
		},
		{
			name:    "value in the metadata namespace",
			body:    `<AttributeValue>wiki-users</AttributeValue>`,
			wantErr: `RequestedAttribute: unexpected element AttributeValue in namespace "urn:oasis:names:tc:SAML:2.0:metadata"`,
		},
		{
			name:    "value in no namespace",
			body:    `<AttributeValue xmlns="">wiki-users</AttributeValue>`,
			wantErr: `RequestedAttribute: unexpected element AttributeValue in namespace ""`,
		},
		{
			name:    "value in another namespace",
			body:    `<x:AttributeValue xmlns:x="urn:x">wiki-users</x:AttributeValue>`,
			wantErr: `RequestedAttribute: unexpected element AttributeValue in namespace "urn:x"`,
		},
		{
			name:    "value in the metadata namespace after a valid one",
			body:    `<saml:AttributeValue>wiki-users</saml:AttributeValue><AttributeValue>staff</AttributeValue>`,
			wantErr: `RequestedAttribute: unexpected element AttributeValue in namespace "urn:oasis:names:tc:SAML:2.0:metadata"`,
		},
		{
			name:    "another element",
			body:    `<saml:AttributeValue>wiki-users</saml:AttributeValue><saml:Attribute Name="groups"/>`,
			wantErr: `RequestedAttribute: unexpected element Attribute in namespace "urn:oasis:names:tc:SAML:2.0:assertion"`,
		},
	} {
		var ra RequestedAttribute
		err := xml.Unmarshal([]byte(open+tc.body+`</RequestedAttribute>`), &ra)
		if tc.wantErr != "" {
			assert.Check(t, is.ErrorContains(err, tc.wantErr), tc.name)
			continue
		}
		assert.Check(t, err, tc.name)
		assert.Check(t, is.Equal(ra.Name, "groups"), tc.name)
		assert.Check(t, ra.IsRequired != nil && *ra.IsRequired, tc.name)
		var got []string //nolint:prealloc // nil if there are none, as in want
		for _, v := range ra.Values {
			got = append(got, v.Value)
		}
		assert.Check(t, is.DeepEqual(got, tc.want), tc.name)
	}

	// The error fails the whole metadata document, as a missing index on
	// an AttributeConsumingService does, so that no RequestedAttribute
	// is kept that asks for more than the document lists.
	const md = `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com/">` +
		`<SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
		`<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/acs" index="1"/>` +
		`<AttributeConsumingService index="1"><ServiceName xml:lang="en">s</ServiceName>` +
		`<RequestedAttribute Name="groups"><AttributeValue>wiki-users</AttributeValue></RequestedAttribute>` +
		`</AttributeConsumingService></SPSSODescriptor></EntityDescriptor>`
	var ed EntityDescriptor
	assert.Check(t, is.ErrorContains(xml.Unmarshal([]byte(md), &ed), "RequestedAttribute: unexpected element AttributeValue"))
}

// A RequestedAttribute with values, as this package marshals it, is
// still decoded with those values.
func TestRequestedAttributeValuesRoundTrip(t *testing.T) {
	required := true
	in := RequestedAttribute{
		Attribute: Attribute{
			Name:   "groups",
			Values: []AttributeValue{{Type: "xs:string", Value: "wiki-users"}},
		},
		IsRequired: &required,
	}
	buf, err := xml.Marshal(in)
	assert.NilError(t, err)
	var out RequestedAttribute
	assert.NilError(t, xml.Unmarshal(buf, &out))
	assert.Check(t, is.DeepEqual(out, in))
}
