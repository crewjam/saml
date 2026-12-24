package saml

import (
	"encoding/xml"
	"testing"
	"time"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// SAML times are xs:dateTime values (saml-core §1.3.3), whose surrounding
// whitespace is not significant (XML Schema Part 2 §4.3.6).
func TestRelaxedTimeWhitespace(t *testing.T) {
	want := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, text := range []string{
		" 2030-01-02T03:04:05Z", "2030-01-02T03:04:05Z ", "\r\n\t2030-01-02T03:04:05Z\t\r\n",
		" 2030-01-02T03:04:05.000Z ", " 2030-01-02T03:04:05 ", " 2030-01-02T05:04:05+02:00 ",
	} {
		var got RelaxedTime
		assert.Check(t, got.UnmarshalText([]byte(text)), "%q", text)
		assert.Check(t, time.Time(got).Equal(want), "%q: %s", text, got)
	}

	// Whitespace alone is not a time, nor an absent one, which could read as
	// "no limit". Whitespace inside a time, and other kinds of space, are errors.
	for _, text := range []string{
		" ", "\r\n", "2030-01-02 T03:04:05Z", "2030-01-02 03:04:05Z", "2030-01-02T03:04:05 Z",
		"2030-01-02T03:04:05Z 2031-01-02T03:04:05Z", "\u00a02030-01-02T03:04:05Z", "\v2030-01-02T03:04:05Z",
	} {
		var got RelaxedTime
		assert.Check(t, got.UnmarshalText([]byte(text)) != nil, "%q", text)
	}
}

func TestTimeAttributeWhitespace(t *testing.T) {
	want := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	const value = `" 2030-01-02T03:04:05Z&#10;"`

	var entity EntityDescriptor
	assert.NilError(t, xml.Unmarshal([]byte(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="e" validUntil=`+value+`/>`), &entity))
	assert.Check(t, entity.ValidUntil.Equal(want))
	var entities EntitiesDescriptor
	assert.NilError(t, xml.Unmarshal([]byte(`<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" validUntil=`+value+`/>`), &entities))
	assert.Check(t, entities.ValidUntil.Equal(want))
	var role IDPSSODescriptor
	assert.NilError(t, xml.Unmarshal([]byte(`<IDPSSODescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" validUntil=`+value+`/>`), &role))
	assert.Check(t, role.ValidUntil.Equal(want))

	// The limits of an assertion are read, not dropped.
	var conditions Conditions
	assert.NilError(t, xml.Unmarshal([]byte(`<Conditions xmlns="urn:oasis:names:tc:SAML:2.0:assertion" NotBefore=`+value+` NotOnOrAfter=`+value+`/>`), &conditions))
	assert.Check(t, conditions.NotBefore.Equal(want))
	assert.Check(t, conditions.NotOnOrAfter.Equal(want))
	assert.Check(t, is.ErrorContains(xml.Unmarshal([]byte(`<Conditions xmlns="urn:oasis:names:tc:SAML:2.0:assertion" NotOnOrAfter=" "/>`), &conditions), "parsing time"))
}
