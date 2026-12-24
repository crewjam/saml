package xmlenc

import (
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// XML Encryption 1.1 §5.8.3 identifies SHA-384 with a URI of its own, not the
// one of RFC 4051 that this package writes.
func TestDecryptXMLEncSHA384Identifier(t *testing.T) {
	const uri = "http://www.w3.org/2001/04/xmlenc#sha384"
	key, cert := newKeyAndCert(t)
	mgf1p := OAEP()
	mgf1p.DigestMethod = SHA384
	for name, encrypter := range map[string]RSA{"rsa-oaep": OAEP_SHA384(), "rsa-oaep-mgf1p": mgf1p} {
		el, err := encrypter.Encrypt(cert, []byte("hello"), nil)
		assert.NilError(t, err, name)
		digest := el.FindElement(".//EncryptedKey/EncryptionMethod/DigestMethod")
		assert.Check(t, is.Equal(digest.SelectAttrValue("Algorithm", ""), "http://www.w3.org/2001/04/xmldsig-more#sha384"), "%s: what is written has not changed", name)

		digest.CreateAttr("Algorithm", uri)
		plaintext, err := Decrypt(key, el)
		assert.NilError(t, err, name)
		assert.Check(t, is.Equal(string(plaintext), "hello"), name)
	}

	// The identifier means SHA-384, not whatever the sender used.
	el, err := OAEP_SHA512().Encrypt(cert, []byte("hello"), nil)
	assert.NilError(t, err)
	el.FindElement(".//EncryptedKey/EncryptionMethod/DigestMethod").CreateAttr("Algorithm", uri)
	_, err = Decrypt(key, el)
	assert.Check(t, err != nil, "a SHA-512 digest named SHA-384")
}
