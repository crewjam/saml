package saml

import (
	"encoding/xml"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// The prefix of a RoleDescriptor's xsi:type used to be looked for among every
// attribute of each element that could declare it, and that search was made
// again for each RoleDescriptor (or each xsi:type attribute) of the element.
// With 40,000 attributes and 40,000 types that was seconds of work, and
// minutes for a document still under the 10 MiB a metadata fetch accepts.
// An element's declarations are now gathered a single time, so an xsi:type
// whose prefix is declared nowhere is as cheap as one that has no prefix.
func TestRoleDescriptorTypesCost(t *testing.T) {
	const count = 40000
	var attrs strings.Builder
	for i := range count {
		fmt.Fprintf(&attrs, ` a%d=""`, i)
	}
	const md = `xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"`
	roles := func(xsiType string) string {
		return strings.Repeat(`<RoleDescriptor xsi:type="`+xsiType+`"/>`, count)
	}
	for _, tc := range []struct {
		name     string
		document func(xsiType string) (string, any)
	}{
		{"attributes of EntityDescriptor", func(xsiType string) (string, any) {
			return `<EntityDescriptor ` + md + attrs.String() + `>` + roles(xsiType) + `</EntityDescriptor>`, &EntityDescriptor{}
		}},
		{"attributes of EntitiesDescriptor", func(xsiType string) (string, any) {
			return `<EntitiesDescriptor ` + md + attrs.String() + `><EntityDescriptor>` + roles(xsiType) + `</EntityDescriptor></EntitiesDescriptor>`, &EntitiesDescriptor{}
		}},
		{"attributes of RoleDescriptor", func(xsiType string) (string, any) {
			return `<EntityDescriptor ` + md + `><RoleDescriptor` + attrs.String() + strings.Repeat(` xsi:type="`+xsiType+`"`, count) + `/></EntityDescriptor>`, &EntityDescriptor{}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parse := func(xsiType string) time.Duration {
				input, v := tc.document(xsiType)
				start := time.Now()
				assert.NilError(t, xml.Unmarshal([]byte(input), v))
				return time.Since(start)
			}
			// Only one character of each xsi:type separates the control
			// from the attack: with "." for ":" there is no prefix to
			// resolve, and the documents are otherwise the same.
			control := parse("p.t")
			attack := parse("p:t")
			for range 2 {
				if attack <= 4*control {
					break
				}
				attack = min(attack, parse("p:t"))
			}
			assert.Check(t, attack <= 4*control, `xsi:type="p:t" took %v, "p.t" %v`, attack, control)
		})
	}
}

// Which declaration resolves a prefix is unchanged: of several declarations
// of it on one element the first counts, and the RoleDescriptor's own
// declarations are consulted before those of the elements around it.
func TestRoleDescriptorTypeDeclaredTwice(t *testing.T) {
	var eds EntitiesDescriptor
	assert.NilError(t, xml.Unmarshal([]byte(`<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:p="urn:outer:1" xmlns:p="urn:outer:2" xmlns:q="urn:outer:q">`+
		`<EntityDescriptor xmlns:p="urn:entity:1" xmlns:p="urn:entity:2">`+
		`<RoleDescriptor xmlns:p="urn:role:1" xmlns:p="urn:role:2" xsi:type="p:t"/>`+
		`<RoleDescriptor xsi:type="p:t"/>`+
		`<RoleDescriptor xsi:type="q:t"/>`+
		`<RoleDescriptor xsi:type="r:t"/>`+
		`</EntityDescriptor>`+
		`<EntitiesDescriptor><EntityDescriptor><RoleDescriptor xsi:type="p:t"/></EntityDescriptor></EntitiesDescriptor>`+
		`</EntitiesDescriptor>`), &eds))
	roles := slices.Concat(eds.EntityDescriptors[0].RoleDescriptors, eds.EntitiesDescriptors[0].EntityDescriptors[0].RoleDescriptors)
	got := make([]xml.Name, 0, len(roles))
	for _, rd := range roles {
		got = append(got, rd.XSIType)
	}
	assert.Check(t, is.DeepEqual(got, []xml.Name{
		{Space: "urn:role:1", Local: "t"},
		{Space: "urn:entity:1", Local: "t"},
		{Space: "urn:outer:q", Local: "t"},
		{Local: "r:t"},
		{Space: "urn:outer:1", Local: "t"},
	}))
}
