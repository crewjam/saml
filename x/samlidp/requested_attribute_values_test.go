package samlidp_test

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/crewjam/saml/x/samlidp"
)

// TestReleaseRequestedAttributeValuesFromMetadata checks that, with
// ReleaseRequestedAttributesOnly, an SP is sent only the values that the
// RequestedAttribute in its metadata lists (saml-metadata §2.4.4.2), and
// that metadata whose AttributeValue is outside the assertion namespace
// is refused: it used to be read as listing no values, which asks for
// all of them.
func TestReleaseRequestedAttributeValuesFromMetadata(t *testing.T) {
	keys(t)
	ctx := context.Background()
	const metadata = `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" ` +
		`xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" entityID="https://wiki.example.com/saml/metadata">` +
		`<SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
		`<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://wiki.example.com/saml/acs" index="1"/>` +
		`<AttributeConsumingService index="1"><ServiceName xml:lang="en">Wiki</ServiceName>` +
		`<RequestedAttribute Name="groups">VALUE</RequestedAttribute>` +
		`</AttributeConsumingService></SPSSODescriptor></EntityDescriptor>`
	subject := samlidp.Subject{
		NameID:       "alice",
		AuthnInstant: testSubject.AuthnInstant,
		Attributes: []samlidp.Attribute{
			{Name: "groups", Values: []string{"wiki-users", "payroll-admins", "incident-response"}},
		},
	}

	for _, tc := range []struct {
		name, value string
		want        []string
		wantErr     string
	}{
		{name: "no values", value: ``, want: []string{"wiki-users", "payroll-admins", "incident-response"}},
		{name: "assertion namespace", value: `<saml:AttributeValue>wiki-users</saml:AttributeValue>`, want: []string{"wiki-users"}},
		{name: "metadata namespace", value: `<AttributeValue>wiki-users</AttributeValue>`, wantErr: "RequestedAttribute: unexpected element AttributeValue"},
	} {
		sp, err := samlidp.ParseMetadata([]byte(strings.Replace(metadata, "VALUE", tc.value, 1)))
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%s: ParseMetadata: got %v, want an error with %q", tc.name, err, tc.wantErr)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		idp, err := samlidp.New(idpEntityID, samlidp.StaticServiceProviders(sp), samlidp.WithSigningKey(idpKey, idpCert))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		req, err := idp.IDPInitiated(ctx, sp.EntityID, "")
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		msg, err := idp.Response(ctx, req, subject, samlidp.ReleaseRequestedAttributesOnly())
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var got []string
		for _, s := range decodeResponse(t, msg).Assertion.AttributeStatements {
			for _, attr := range s.Attributes {
				for _, v := range attr.Values {
					got = append(got, v.Value)
				}
			}
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: released %q, want %q", tc.name, got, tc.want)
		}
	}
}
