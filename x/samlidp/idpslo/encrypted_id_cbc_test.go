package idpslo_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/x/samlidp"
	"github.com/crewjam/saml/x/samlidp/idpslo"
	"github.com/crewjam/saml/x/samlsp"
	"github.com/crewjam/saml/x/samlsp/slo"
	"github.com/crewjam/saml/xmlenc"
)

// ParseRequest refuses a NameID that an SP encrypted with AES-CBC, which
// does not authenticate the ciphertext, unless the application sets
// saml.IdentityProvider.AcceptCBCEncryptedID.
func TestCBCEncryptedNameID(t *testing.T) {
	for _, tc := range []struct {
		name      string
		idpConfig []samlidp.Option
		accepted  bool
	}{
		{"refused by default", nil, false},
		{"accepted with AcceptCBCEncryptedID", []samlidp.Option{
			samlidp.WithIdentityProvider(func(idp *saml.IdentityProvider) { idp.AcceptCBCEncryptedID = true }),
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			idpKey, idpCert := keyPair(t, 0)
			w := newWorld(t, worldOptions{
				idp:       []idpslo.EndpointOption{idpslo.WithDecryptionKey(idpKey, idpCert)},
				idpConfig: tc.idpConfig,
				sp:        [2][]slo.EndpointOption{{slo.EncryptNameID}},
				spConfig: [2][]samlsp.Option{{
					samlsp.WithServiceProvider(func(sp *saml.ServiceProvider) {
						sp.LogoutNameIDEncrypter = xmlenc.OAEP() // AES-128-CBC
					}),
				}},
			})
			p1, a1 := w.login(t, 0, "s1")

			out, err := w.sps[0].slo.Request(ctx, a1.NameID, "", samlsp.WithBinding(saml.HTTPPostBinding))
			if err != nil {
				t.Fatal(err)
			}
			if fields := formOf(t, out); strings.Contains(fields.Get("SAMLRequest"), "alice") {
				t.Fatal("not encrypted")
			}
			req, err := w.logout.ParseRequest(ctx, toIDP(t, out))
			if !tc.accepted {
				if !errors.Is(err, saml.ErrUnsupported) || errors.Is(err, saml.ErrDecryptionFailed) {
					t.Fatalf("an AES-CBC EncryptedID was not refused undecrypted: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !req.Matches(p1) {
				t.Fatalf("decrypted NameID %+v does not match %+v", req.NameID, p1.NameID)
			}
		})
	}
}
