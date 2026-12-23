package saml

import (
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// saml-metadata §2.4.4, as amended by erratum E87: the default
// AttributeConsumingService is the first with isDefault="true", else the
// first without isDefault="false", else the first.
func TestDefaultAttributeConsumingService(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		name      string
		isDefault []*bool
		want      int
	}{
		{"none marked", []*bool{nil, nil}, 1},
		{"second true", []*bool{nil, &yes}, 2},
		{"two true", []*bool{&no, &yes, &yes}, 2},
		{"first false", []*bool{&no, nil, nil}, 2},
		{"all false", []*bool{&no, &no}, 1},
		{"no services", nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			descriptor := &SPSSODescriptor{}
			for i, isDefault := range tc.isDefault {
				descriptor.AttributeConsumingServices = append(descriptor.AttributeConsumingServices,
					AttributeConsumingService{Index: i + 1, IsDefault: isDefault})
			}
			assert.Check(t, is.Equal(tc.want, defaultAttributeConsumingService(descriptor).Index))
		})
	}
}
