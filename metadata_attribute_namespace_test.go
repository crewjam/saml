package saml

import (
	"encoding/xml"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// The attributes that an IdP or an attribute authority says it supports are
// saml:Attribute elements (saml-metadata §2.4.3 and §2.4.7), so they are in
// the assertion namespace, not in that of the metadata around them.
func TestMetadataAttributeNamespace(t *testing.T) {
	const assertionNS, metadataNS = "urn:oasis:names:tc:SAML:2.0:assertion", "urn:oasis:names:tc:SAML:2.0:metadata"
	want := []Attribute{
		{Name: "mail", NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic", Values: []AttributeValue{{Value: "a"}, {Value: "b"}}},
		{Name: "uid", FriendlyName: "user"},
	}
	document := func(prefix string) string {
		attributes := strings.ReplaceAll(`<P:Attribute Name="mail" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">`+
			`<saml:AttributeValue>a</saml:AttributeValue><saml:AttributeValue>b</saml:AttributeValue></P:Attribute>`+
			`<P:Attribute Name="uid" FriendlyName="user"/>`, "P:", prefix+":")
		return `<md:EntityDescriptor xmlns:md="` + metadataNS + `" xmlns:saml="` + assertionNS + `" xmlns:other="urn:other" entityID="https://idp.example.com">` +
			`<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
			`<md:SingleSignOnService Binding="` + HTTPRedirectBinding + `" Location="https://idp.example.com/sso"/>` + attributes + `</md:IDPSSODescriptor>` +
			`<md:AttributeAuthorityDescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
			`<md:AttributeService Binding="` + SOAPBinding + `" Location="https://idp.example.com/aa"/>` + attributes + `</md:AttributeAuthorityDescriptor>` +
			`</md:EntityDescriptor>`
	}
	parse := func(data string) *EntityDescriptor {
		var ed EntityDescriptor
		assert.NilError(t, xml.Unmarshal([]byte(data), &ed))
		assert.Assert(t, is.Len(ed.IDPSSODescriptors, 1))
		assert.Assert(t, is.Len(ed.AttributeAuthorityDescriptors, 1))
		return &ed
	}

	// "md" is what earlier releases wrote.
	for _, prefix := range []string{"saml", "md"} {
		ed := parse(document(prefix))
		for range 2 { // as parsed, and as parsed again after writing
			assert.Check(t, is.DeepEqual(ed.IDPSSODescriptors[0].Attributes, want), prefix)
			assert.Check(t, is.DeepEqual(ed.AttributeAuthorityDescriptors[0].Attributes, want), prefix)

			buf, err := xml.Marshal(ed)
			assert.NilError(t, err)
			doc := etree.NewDocument()
			assert.NilError(t, doc.ReadFromBytes(buf))
			elements := doc.FindElements("//Attribute")
			assert.Check(t, is.Len(elements, 4), prefix)
			for _, el := range elements {
				assert.Check(t, is.Equal(el.NamespaceURI(), assertionNS), prefix)
				assert.Check(t, is.Equal(el.Parent().NamespaceURI(), metadataNS), prefix)
			}
			ed = parse(string(buf))
		}
	}

	// An Attribute of any other namespace is something else.
	ed := parse(document("other"))
	assert.Check(t, is.Len(ed.IDPSSODescriptors[0].Attributes, 0))
	assert.Check(t, is.Len(ed.AttributeAuthorityDescriptors[0].Attributes, 0))
}
