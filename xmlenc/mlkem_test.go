package xmlenc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

func parseXML(t *testing.T, s string) *etree.Element {
	t.Helper()
	doc := etree.NewDocument()
	assert.NilError(t, doc.ReadFromString(s))
	return doc.Root()
}

func decryptMLKEM(key crypto.Decapsulator, encryptedDataEl *etree.Element) ([]byte, error) {
	encryptedKeyEl := encryptedDataEl.FindElement("./KeyInfo/EncryptedKey")
	contentKey, err := DecryptMLKEMKey(key, encryptedKeyEl)
	if err != nil {
		return nil, err
	}
	encryptedDataEl = encryptedDataEl.Copy()
	encryptedDataEl.RemoveChild(encryptedDataEl.SelectElement("KeyInfo"))
	return Decrypt(contentKey, encryptedDataEl)
}

// The vectors are made with Python's cryptography package, from the format
// that the documentation of MLKEM describes.
func TestMLKEMVectors(t *testing.T) {
	for _, size := range []string{"768", "1024"} {
		t.Run(size, func(t *testing.T) {
			data, err := os.ReadFile("testdata/mlkem_" + size + ".json") //nolint:gosec // a test file
			assert.NilError(t, err)
			var vector struct {
				Seed, PublicKey []byte
				EncryptedData   string
			}
			assert.NilError(t, json.Unmarshal(data, &vector))
			var key crypto.Decapsulator
			if size == "768" {
				key, err = mlkem.NewDecapsulationKey768(vector.Seed)
			} else {
				key, err = mlkem.NewDecapsulationKey1024(vector.Seed)
			}
			assert.NilError(t, err)

			pub, err := ParseMLKEMPublicKey(vector.PublicKey)
			assert.NilError(t, err)
			assert.Check(t, is.DeepEqual(pub.Bytes(), key.Encapsulator().Bytes()))
			der, err := MarshalMLKEMPublicKey(key.Encapsulator())
			assert.NilError(t, err)
			assert.Check(t, is.DeepEqual(der, vector.PublicKey))

			plaintext, err := decryptMLKEM(key, parseXML(t, vector.EncryptedData))
			assert.NilError(t, err)
			assert.Check(t, is.Equal(string(plaintext), "<secret/>"))

			for _, change := range [][2]string{
				{"aes256-gcm\"/><KeyInfo", "aes128-gcm\"/><KeyInfo"},
				{"http://www.w3.org/2009/xmlenc11#aes256-gcm\"/><KeyInfo", "http://www.w3.org/2001/04/xmlenc#aes256-cbc\"/><KeyInfo"},
				{"hmac-sha384", "hmac-sha256"},
				{"#hkdf", "#other"},
				{"<KeyLength>32<", "<KeyLength>16<"},
				{"<Info>", "<Info>AAAA"},
				{"<Info>", "<Salt>AAAA</Salt><Info>"},
				{"#ml-kem-" + size, "#ml-kem-512"},
			} {
				changed := strings.Replace(vector.EncryptedData, change[0], change[1], 1)
				assert.Assert(t, changed != vector.EncryptedData, change[0])
				_, err := decryptMLKEM(key, parseXML(t, changed))
				assert.Check(t, err != nil, change[1])
			}

			// Decrypt must not use ML-KEM by itself.
			_, err = Decrypt(key, parseXML(t, vector.EncryptedData))
			var notImplemented ErrAlgorithmNotImplemented
			assert.Check(t, errors.As(err, &notImplemented), "%v", err)
		})
	}
}

func TestMLKEMRoundTrip(t *testing.T) {
	key768, err := mlkem.GenerateKey768()
	assert.NilError(t, err)
	key1024, err := mlkem.GenerateKey1024()
	assert.NilError(t, err)
	other, err := mlkem.GenerateKey768()
	assert.NilError(t, err)
	for _, key := range []crypto.Decapsulator{key768, key1024} {
		el, err := MLKEM{}.Encrypt(key.Encapsulator(), []byte("secret"), nil)
		assert.NilError(t, err)
		doc := etree.NewDocument()
		doc.SetRoot(el)
		s, err := doc.WriteToString()
		assert.NilError(t, err)
		plaintext, err := decryptMLKEM(key, parseXML(t, s))
		assert.NilError(t, err)
		assert.Check(t, is.Equal(string(plaintext), "secret"))
		_, err = decryptMLKEM(other, parseXML(t, s))
		assert.Check(t, err != nil, "another key")
	}
}

func TestMLKEMWrongKeys(t *testing.T) {
	for _, key := range []interface{}{nil, []byte("x"), &rsa.PublicKey{}, &x509.Certificate{}, (*mlkem.EncapsulationKey768)(nil)} {
		_, err := MLKEM{}.Encrypt(key, []byte("x"), nil)
		var incorrect ErrIncorrectKeyType
		assert.Check(t, errors.As(err, &incorrect), "%T: %v", key, err)
	}
	_, err := DecryptMLKEMKey(nil, etree.NewElement("EncryptedKey"))
	assert.Check(t, err != nil)
	key, err := mlkem.GenerateKey768()
	assert.NilError(t, err)
	_, err = DecryptMLKEMKey(key, etree.NewElement("EncryptedKey"))
	assert.Check(t, err != nil)

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	assert.NilError(t, err)
	ecDER, err := x509.MarshalPKIXPublicKey(ecKey.Public())
	assert.NilError(t, err)
	_, err = ParseMLKEMPublicKey(ecDER)
	var notImplemented ErrAlgorithmNotImplemented
	assert.Check(t, errors.As(err, &notImplemented), "%v", err)
	der, err := MarshalMLKEMPublicKey(key.Encapsulator())
	assert.NilError(t, err)
	for _, bad := range [][]byte{nil, der[:len(der)-1], append(der, 0)} {
		_, err = ParseMLKEMPublicKey(bad)
		assert.Check(t, err != nil)
	}
}
