package saml

import (
	"encoding/xml"
	"math/rand"
	"os"
	"testing"
	"time"

	"gotest.tools/v3/assert"
)

// randomLetters returns n letters drawn from alphabet. Random text of two
// letters is about the worst input for the match search of DEFLATE: every
// position has a full chain of candidates, none of them a long match.
func randomLetters(alphabet string, n int) string {
	random := rand.New(rand.NewSource(1)) //nolint:gosec // deterministic test input
	rv := make([]byte, n)
	for i := range rv {
		rv[i] = alphabet[random.Intn(len(alphabet))]
	}
	return string(rv)
}

// What a peer has a message repeat (the Location of an endpoint in its
// metadata, the ID of its request) must not decide how long the message
// takes to deflate.
func TestDeflateCostDoesNotDependOnPeerText(t *testing.T) {
	const size = 256 << 10
	const twoLetters = "ab"
	const manyLetters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

	for _, tc := range []struct {
		name   string
		encode func(t *testing.T, text string)
	}{
		{"AuthnRequest", func(t *testing.T, text string) {
			buf, err := os.ReadFile("testdata/SP_IDPMetadata")
			assert.NilError(t, err)
			sp := ServiceProvider{
				MetadataURL: mustParseURL("https://sp.example.com/saml2/metadata"),
				AcsURL:      mustParseURL("https://sp.example.com/saml2/acs"),
				IDPMetadata: &EntityDescriptor{},
			}
			assert.NilError(t, xml.Unmarshal(buf, sp.IDPMetadata))
			endpoints := sp.IDPMetadata.IDPSSODescriptors[0].SingleSignOnServices
			for i := range endpoints {
				endpoints[i].Location = "https://idp.example.com/" + text
			}
			_, err = sp.MakeRedirectAuthenticationRequest("relay")
			assert.NilError(t, err)
		}},
		{"LogoutRequest.Redirect", func(_ *testing.T, text string) {
			req := LogoutRequest{ID: "id-1", Destination: "https://idp.example.com/" + text}
			req.Redirect("relay")
		}},
		{"LogoutResponse.Redirect", func(_ *testing.T, text string) {
			resp := LogoutResponse{ID: "id-1", InResponseTo: text, Destination: "https://idp.example.com/slo"}
			resp.Redirect("relay")
		}},
		{"logout state", func(t *testing.T, text string) {
			test := NewIdentityProviderTest(t, applyKey)
			_, err := test.IDP.encodeLogoutState(&logoutState{
				Initiator: &logoutInitiator{ServiceProviderID: test.SP.MetadataURL.String(), RequestID: text},
			})
			assert.NilError(t, err)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cost := func(alphabet string) time.Duration {
				text := randomLetters(alphabet, size)
				start := time.Now()
				tc.encode(t, text)
				return time.Since(start)
			}
			control := cost(manyLetters)
			observed := cost(twoLetters)
			t.Logf("%d random letters out of %d: %s, out of %d: %s", size, len(manyLetters), control, len(twoLetters), observed)
			// At flate.BestCompression the two letters take seconds,
			// hundreds of times the control.
			if limit := 20*control + 500*time.Millisecond; observed > limit {
				t.Errorf("deflating text of two letters took %s, more than %s", observed, limit)
			}
		})
	}
}
