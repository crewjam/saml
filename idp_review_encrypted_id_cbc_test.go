package saml

import (
	"encoding/base64"
	"errors"
	"net/http"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/crewjam/saml/xmlenc"
)

// cipherEncryptedIDLogoutRequest returns a LogoutRequest of the SP whose
// NameID is in an EncryptedID, encrypted to the IdP with blockCipher. If
// tamper is true, the ciphertext is then modified so that it no longer
// decrypts to an element.
func (test *sloTest) cipherEncryptedIDLogoutRequest(t *testing.T, blockCipher xmlenc.BlockCipher, tamper bool) *LogoutRequest {
	t.Helper()
	encrypter := xmlenc.OAEP()
	encrypter.BlockCipher = blockCipher

	req := test.logoutRequest()
	encryptedID, err := encryptIdentifier(req.NameID.Element(), test.IDP.Certificate, encrypter, nil)
	assert.NilError(t, err)
	if tamper {
		// The ciphertext starts with the IV (CBC) or the nonce (GCM).
		cipherValue := encryptedID.FindElement("./EncryptedData/CipherData/CipherValue")
		ciphertext, err := base64.StdEncoding.DecodeString(cipherValue.Text())
		assert.NilError(t, err)
		ciphertext[0] ^= 1
		cipherValue.SetText(base64.StdEncoding.EncodeToString(ciphertext))
	}
	req.EncryptedID = encryptedID
	req.NameID = nil
	return req
}

// A LogoutRequest is signed by the service provider that sends it, which
// need not be the one that encrypted its EncryptedID. A CBC ciphertext is not
// authenticated, and whether the IdP answers with a LogoutResponse shows
// whether it decrypted to an identifier, so the IdP must not decrypt one
// unless AcceptCBCEncryptedID is set: the answer must not depend on the
// ciphertext.
func TestIDPRefusesCBCEncryptedID(t *testing.T) {
	for _, tc := range []struct {
		name        string
		blockCipher xmlenc.BlockCipher
		tamper      bool
		acceptCBC   bool
		wantErr     error // nil if the request is accepted
	}{
		{"aes128-cbc", xmlenc.AES128CBC, false, false, ErrUnsupported},
		{"aes192-cbc", xmlenc.AES192CBC, false, false, ErrUnsupported},
		{"aes256-cbc", xmlenc.AES256CBC, false, false, ErrUnsupported},
		{"aes128-cbc, modified", xmlenc.AES128CBC, true, false, ErrUnsupported},
		{"aes192-cbc, modified", xmlenc.AES192CBC, true, false, ErrUnsupported},
		{"aes256-cbc, modified", xmlenc.AES256CBC, true, false, ErrUnsupported},
		{"aes128-gcm", xmlenc.AES128GCM, false, false, nil},
		{"aes256-gcm", xmlenc.AES256GCM, false, false, nil},
		{"aes256-gcm, modified", xmlenc.AES256GCM, true, false, ErrDecryptionFailed},
		{"aes256-cbc with AcceptCBCEncryptedID", xmlenc.AES256CBC, false, true, nil},
		{"aes256-cbc with AcceptCBCEncryptedID, modified", xmlenc.AES256CBC, true, true, ErrDecryptionFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			test := newSLOTest(t)
			test.IDP.AcceptCBCEncryptedID = tc.acceptCBC
			logoutRequest := test.cipherEncryptedIDLogoutRequest(t, tc.blockCipher, tc.tamper)

			req, err := NewIdpLogoutRequest(&test.IDP, test.redirectRequest(t, logoutRequest))
			assert.NilError(t, err)
			err = req.Validate()
			w := test.serve(test.redirectRequest(t, logoutRequest))

			if tc.wantErr == nil {
				assert.NilError(t, err)
				assert.Check(t, is.Equal(sloTestNameID, req.Request.NameID.Value))
				assert.Check(t, is.Equal(http.StatusFound, w.Code))
				assert.Check(t, is.Equal(1, test.sessions.calls))
				return
			}
			assert.Check(t, errors.Is(err, tc.wantErr), "%v", err)
			if tc.wantErr == ErrUnsupported {
				// Refused for its algorithm, before anything is decrypted.
				assert.Check(t, !errors.Is(err, ErrDecryptionFailed), "%v", err)
				assert.Check(t, is.ErrorContains(err, tc.blockCipher.Algorithm()))
			}
			assert.Check(t, req.Request.NameID == nil)
			assert.Check(t, is.Equal(http.StatusBadRequest, w.Code))
			assert.Check(t, is.Equal(0, test.sessions.calls))
		})
	}
}

// The IdP metadata lists the block ciphers the IdP decrypts, so that service
// providers do not choose one it refuses.
func TestIDPMetadataListsCBCOnlyWhenAccepted(t *testing.T) {
	cbc := []string{xmlenc.AES128CBC.Algorithm(), xmlenc.AES192CBC.Algorithm(), xmlenc.AES256CBC.Algorithm()}
	listed := func(idp *IdentityProvider) map[string]bool {
		algorithms := map[string]bool{}
		for _, kd := range idp.Metadata().IDPSSODescriptors[0].KeyDescriptors {
			for _, method := range kd.EncryptionMethods {
				algorithms[method.Algorithm] = true
			}
		}
		return algorithms
	}

	test := newSLOTest(t)
	algorithms := listed(&test.IDP)
	assert.Check(t, algorithms[xmlenc.AES256GCM.Algorithm()])
	for _, algorithm := range cbc {
		assert.Check(t, !algorithms[algorithm], algorithm)
	}

	test.IDP.AcceptCBCEncryptedID = true
	algorithms = listed(&test.IDP)
	assert.Check(t, algorithms[xmlenc.AES256GCM.Algorithm()])
	for _, algorithm := range cbc {
		assert.Check(t, algorithms[algorithm], algorithm)
	}
}
