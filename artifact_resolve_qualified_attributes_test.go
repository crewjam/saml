package saml

import (
	"encoding/xml"
	"testing"
	"time"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// The artifact bindings read an ArtifactResolve with plain xml.Unmarshal.
// A namespace declaration or a qualified attribute named after one of its
// attributes, or its Issuer's, must not replace the unqualified one: an
// unused declaration added to a signed ArtifactResolve leaves an exclusive
// C14N signature valid.
func TestArtifactResolveReadsOnlyUnqualifiedAttributes(t *testing.T) {
	const signed = `ID="id-1" Version="2.0" IssueInstant="2020-01-01T00:00:00Z" Destination="https://sp.example.com/ars"`
	for name, extra := range map[string]string{
		"namespace declarations": `xmlns:ID="id-2" xmlns:Version="1.1" xmlns:IssueInstant="2099-01-01T00:00:00Z" xmlns:Destination="https://attacker.example.com/"`,
		"qualified attributes":   `xmlns:x="urn:x" x:ID="id-2" x:Version="1.1" x:IssueInstant="2099-01-01T00:00:00Z" x:Destination="https://attacker.example.com/"`,
	} {
		t.Run(name, func(t *testing.T) {
			data := `<samlp:ArtifactResolve xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ` + signed + ` ` + extra + `>` +
				`<saml:Issuer Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity" xmlns:Format="urn:attacker" xmlns:y="urn:y" y:Format="urn:attacker">https://idp.example.com/</saml:Issuer>` +
				`<samlp:Artifact>AAQAAA==</samlp:Artifact></samlp:ArtifactResolve>`
			var r ArtifactResolve
			assert.NilError(t, xml.Unmarshal([]byte(data), &r))
			assert.Check(t, is.Equal(r.ID, "id-1"))
			assert.Check(t, is.Equal(r.Version, "2.0"))
			assert.Check(t, r.IssueInstant.Equal(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)), "IssueInstant %s", r.IssueInstant)
			assert.Check(t, is.Equal(r.Destination, "https://sp.example.com/ars"))
			assert.Assert(t, r.Issuer != nil)
			assert.Check(t, is.Equal(r.Issuer.Format, "urn:oasis:names:tc:SAML:2.0:nameid-format:entity"))
			assert.Check(t, is.Equal(r.Issuer.Value, "https://idp.example.com/"))
		})
	}
}
