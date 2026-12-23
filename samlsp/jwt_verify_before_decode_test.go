package samlsp

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/crewjam/saml"
)

// A cookie can hold whatever its sender likes, so neither codec may decode
// the JSON of a token until the token's signature has been checked. The
// order shows in the error: a token that this service provider did not sign
// and that is not JSON either has to fail on its signature, not its content.
func TestCodecsVerifySignatureBeforeDecodingToken(t *testing.T) {
	key := covRSAKey(t)
	sessionCodec, trackedRequestCodec := covSessionCodec(t), covTrackedRequestCodec(t)

	session, err := sessionCodec.New(&saml.Assertion{})
	assert.NilError(t, err)
	sessionToken, err := sessionCodec.Encode(session)
	assert.NilError(t, err)
	trackedRequestToken, err := trackedRequestCodec.Encode(TrackedRequest{Index: "abc", SAMLRequestID: "id-1", URI: "/frob"})
	assert.NilError(t, err)

	b64 := base64.RawURLEncoding.EncodeToString
	signed := func(signingString string) string {
		signature, err := jwt.SigningMethodRS256.Sign(signingString, key)
		assert.NilError(t, err)
		return signingString + "." + b64(signature)
	}
	notJSON := b64([]byte("not JSON"))
	otherAlg := b64([]byte(`{"alg":"RS384","typ":"JWT"}`))

	for _, codec := range []struct {
		name   string
		valid  string
		decode func(string) error
	}{
		{"session", sessionToken, func(token string) error {
			_, err := sessionCodec.Decode(token)
			return err
		}},
		{"tracked request", trackedRequestToken, func(token string) error {
			_, err := trackedRequestCodec.Decode(token)
			return err
		}},
	} {
		parts := strings.Split(codec.valid, ".")
		assert.Assert(t, is.Len(parts, 3))
		header, claims, signature := parts[0], parts[1], parts[2]

		for _, tc := range []struct {
			name    string
			token   string
			wantErr error
		}{
			{"valid", codec.valid, nil},

			{"not JSON, one byte for a signature", notJSON + "." + notJSON + ".AA", jwt.ErrTokenSignatureInvalid},
			{"header is not JSON, signature of another token", notJSON + "." + claims + "." + signature, jwt.ErrTokenSignatureInvalid},
			{"claims are not JSON, signature of another token", header + "." + notJSON + "." + signature, jwt.ErrTokenSignatureInvalid},
			{"empty signature", header + "." + claims + ".", jwt.ErrTokenSignatureInvalid},

			{"empty", "", jwt.ErrTokenMalformed},
			{"one segment", "garbage", jwt.ErrTokenMalformed},
			{"two segments", header + "." + claims, jwt.ErrTokenMalformed},
			{"four segments", codec.valid + "." + signature, jwt.ErrTokenMalformed},
			{"signature is not base64", header + "." + claims + ".not base64", jwt.ErrTokenMalformed},

			// a token with our signature still goes through the parser's checks
			{"not JSON, signed", signed(notJSON + "." + notJSON), jwt.ErrTokenMalformed},
			{"header names another algorithm, signed", signed(otherAlg + "." + claims), jwt.ErrTokenSignatureInvalid},
		} {
			t.Run(codec.name+"/"+tc.name, func(t *testing.T) {
				err := codec.decode(tc.token)
				if tc.wantErr == nil {
					assert.NilError(t, err)
					return
				}
				assert.Check(t, is.ErrorIs(err, tc.wantErr))
			})
		}
	}
}
