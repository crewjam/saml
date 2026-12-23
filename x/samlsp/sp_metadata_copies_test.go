package samlsp_test

import (
	"bytes"
	"encoding/xml"
	"strings"
	"testing"
	"time"

	dsig "github.com/russellhaering/goxmldsig"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/x/samlsp"
)

// copiedMetadataOptions returns additions to the SP metadata in which every
// slice and pointer that a document might share with the Config is set.
func copiedMetadataOptions() []samlsp.Option {
	yes := true
	extensions := func() *saml.Extensions {
		return &saml.Extensions{
			SigningMethods:   []saml.SigningMethod{{Algorithm: dsig.RSASHA256SignatureMethod}},
			DigestMethods:    []saml.DigestMethod{{Algorithm: "http://www.w3.org/2001/04/xmlenc#sha256"}},
			ShibbolethScopes: []saml.ShibbolethScope{{Value: "example.com"}},
			Other: []saml.ExtensionElement{{
				XMLName:  xml.Name{Space: "urn:example:ext", Local: "Info"},
				Attrs:    []xml.Attr{{Name: xml.Name{Local: "kind"}, Value: "original"}},
				Children: []saml.ExtensionElement{{XMLName: xml.Name{Space: "urn:example:ext", Local: "Detail"}, CharData: "original"}},
			}},
		}
	}
	org := testOrganization
	org.Extensions = extensions()
	return []samlsp.Option{
		samlsp.WithClock(dsig.NewFakeClockAt(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC))),
		samlsp.WithAttributeConsumingService(saml.AttributeConsumingService{
			Index:               1,
			IsDefault:           &yes,
			ServiceNames:        []saml.LocalizedName{{Lang: "en", Value: "Example"}},
			ServiceDescriptions: []saml.LocalizedName{{Lang: "en", Value: "An example"}},
			RequestedAttributes: []saml.RequestedAttribute{{
				Attribute: saml.Attribute{
					Name: "memberOf",
					Values: []saml.AttributeValue{{
						Value:  "staff",
						NameID: &saml.NameID{Value: "original"},
					}},
				},
				IsRequired: &yes,
			}},
		}),
		samlsp.WithOrganization(org),
		samlsp.WithContactPerson(saml.ContactPerson{
			ContactType:      "technical",
			Extensions:       extensions(),
			EmailAddresses:   []string{"mailto:saml@example.com"},
			TelephoneNumbers: []string{"+1 555 0100"},
		}),
	}
}

// Writing into one metadata document must leave the Config alone: the
// document made after it has to be the same as the one made before.
func TestSPMetadataAdditionsAreCopies(t *testing.T) {
	service := func(md *saml.EntityDescriptor) *saml.AttributeConsumingService {
		return &md.SPSSODescriptors[0].AttributeConsumingServices[0]
	}
	for name, change := range map[string]func(md *saml.EntityDescriptor){
		"service isDefault":       func(md *saml.EntityDescriptor) { *service(md).IsDefault = false },
		"service name":            func(md *saml.EntityDescriptor) { service(md).ServiceNames[0].Value = "changed" },
		"service description":     func(md *saml.EntityDescriptor) { service(md).ServiceDescriptions[0].Value = "changed" },
		"requested attribute":     func(md *saml.EntityDescriptor) { service(md).RequestedAttributes[0].Name = "changed" },
		"attribute isRequired":    func(md *saml.EntityDescriptor) { *service(md).RequestedAttributes[0].IsRequired = false },
		"attribute value":         func(md *saml.EntityDescriptor) { service(md).RequestedAttributes[0].Values[0].Value = "changed" },
		"attribute value NameID":  func(md *saml.EntityDescriptor) { service(md).RequestedAttributes[0].Values[0].NameID.Value = "changed" },
		"organization":            func(md *saml.EntityDescriptor) { md.Organization.OrganizationNames = nil },
		"organization name":       func(md *saml.EntityDescriptor) { md.Organization.OrganizationNames[0].Value = "changed" },
		"organization display":    func(md *saml.EntityDescriptor) { md.Organization.OrganizationDisplayNames[0].Value = "changed" },
		"organization URL":        func(md *saml.EntityDescriptor) { md.Organization.OrganizationURLs[0].Value = "https://changed.example" },
		"organization extensions": func(md *saml.EntityDescriptor) { md.Organization.Extensions.Other = nil },
		"contact email":           func(md *saml.EntityDescriptor) { md.ContactPersons[0].EmailAddresses[0] = "mailto:changed@example.com" },
		"contact telephone":       func(md *saml.EntityDescriptor) { md.ContactPersons[0].TelephoneNumbers[0] = "changed" },
		"contact extensions":      func(md *saml.EntityDescriptor) { md.ContactPersons[0].Extensions.Other = nil },
		"extension signing method": func(md *saml.EntityDescriptor) {
			md.ContactPersons[0].Extensions.SigningMethods[0].Algorithm = "changed"
		},
		"extension digest method": func(md *saml.EntityDescriptor) {
			md.ContactPersons[0].Extensions.DigestMethods[0].Algorithm = "changed"
		},
		"extension scope": func(md *saml.EntityDescriptor) {
			md.ContactPersons[0].Extensions.ShibbolethScopes[0].Value = "changed.example"
		},
		"extension element": func(md *saml.EntityDescriptor) {
			md.ContactPersons[0].Extensions.Other[0].CharData = "changed"
		},
		"extension element attribute": func(md *saml.EntityDescriptor) {
			md.ContactPersons[0].Extensions.Other[0].Attrs[0].Value = "changed"
		},
		"extension element child": func(md *saml.EntityDescriptor) {
			md.ContactPersons[0].Extensions.Other[0].Children[0].CharData = "changed"
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := samlsp.New(spEntityID, nil, copiedMetadataOptions()...)
			if err != nil {
				t.Fatal(err)
			}
			before, err := cfg.MetadataXML(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			change(cfg.Metadata(t.Context()))
			after, err := cfg.MetadataXML(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Errorf("a change to one document is in the next one:\nbefore: %s\nafter: %s", before, after)
			}
		})
	}
}

// A WithMetadata hook that appends to the document it is given must find
// a fresh document each time; otherwise the metadata grows with every
// request for it.
func TestSPMetadataHookDoesNotChangeConfig(t *testing.T) {
	cfg, err := samlsp.New(spEntityID, nil, append(copiedMetadataOptions(),
		samlsp.WithMetadata(func(md *saml.EntityDescriptor) {
			md.Organization.OrganizationNames = append(md.Organization.OrganizationNames,
				saml.LocalizedName{Lang: "de", Value: "Beispiel GmbH"})
			a := &md.SPSSODescriptors[0].AttributeConsumingServices[0].RequestedAttributes[0]
			a.Values = append(a.Values, saml.AttributeValue{Value: "added-value"})
			cp := &md.ContactPersons[0]
			cp.Extensions.Other = append(cp.Extensions.Other,
				saml.ExtensionElement{XMLName: xml.Name{Space: "urn:example:ext", Local: "Added"}, CharData: "added-element"})
		}))...)
	if err != nil {
		t.Fatal(err)
	}
	var doc []byte
	for range 3 {
		if doc, err = cfg.MetadataXML(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	for _, added := range []string{"Beispiel GmbH", "added-value", "added-element"} {
		if n := strings.Count(string(doc), added); n != 1 {
			t.Errorf("the hook adds %q once, the third document has it %d times", added, n)
		}
	}
}
