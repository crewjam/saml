package xmlenc

import (
	"crypto"
	"crypto/mlkem"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// base64Layouts are ways to write base64 text that XML Schema Part 2 §3.2.16
// allows in an element of type xs:base64Binary.
var base64Layouts = map[string]func(string) string{
	"compact":  func(s string) string { return s },
	"LF":       func(s string) string { return wrapBase64(s, "\n") },
	"CR LF":    func(s string) string { return wrapBase64(s, "\r\n") },
	"CR":       func(s string) string { return wrapBase64(s, "\r") },
	"spaces":   func(s string) string { return wrapBase64(s, " ") },
	"tabs":     func(s string) string { return wrapBase64(s, "\t") },
	"indented": func(s string) string { return wrapBase64(s, "\n\t    ") },
	"in the padding": func(s string) string {
		return " " + strings.ReplaceAll(s, "=", " =") + " "
	},
}

// wrapBase64 puts sep before, after and every 64 characters of s.
func wrapBase64(s, sep string) string {
	var b strings.Builder
	b.WriteString(sep)
	for len(s) > 64 {
		b.WriteString(s[:64] + sep)
		s = s[64:]
	}
	return b.String() + s + sep
}

func setLayout(t *testing.T, el *etree.Element, path string, layout func(string) string) {
	t.Helper()
	target := el.FindElement(path)
	assert.Assert(t, target != nil, path)
	target.SetText(layout(target.Text()))
}

func TestDecodeBase64(t *testing.T) {
	for in, want := range map[string]string{
		"":                       "",
		" \t\r\n":                "",
		"aGVsbG8=":               "hello",
		"a G\tV\rs\nb\r\nG 8 =":  "hello",
		"\n    aGVs\n    bG8=\n": "hello",
		"aGVsbA = =":             "hell",
		// Not allowed by the schema, but always accepted around the value.
		"\u00a0aGVs bG8=\u00a0": "hello",
	} {
		got, err := decodeBase64(in)
		assert.NilError(t, err, "%q", in)
		assert.Check(t, is.Equal(string(got), want), "%q", in)
	}
	for name, in := range map[string]string{
		"no padding":            "aGVsbG8",
		"short padding":         "aGVsbA=",
		"excess padding":        "aGVsbG8==",
		"padding in the middle": "aGVs=bG8",
		"only padding":          "====",
		"data after padding":    "aGVsbG8= aGVs",
		"other character":       "aGVs!bG8=",
		"URL alphabet":          "aGVs_-8=",
		"no-break space":        "aGVs\u00a0bG8=",
		"vertical tab":          "aGVs\vbG8=",
		"form feed":             "aGVs\fbG8=",
		"zero width space":      "aGVs\u200bbG8=",
		"NUL":                   "aGVs\x00bG8=",
		"invalid UTF-8":         "aGVs\xffbG8=",
	} {
		_, err := decodeBase64(in)
		var corrupt base64.CorruptInputError
		assert.Check(t, errors.As(err, &corrupt), "%s: %v", name, err)
	}
}

func TestDecryptBase64Whitespace(t *testing.T) {
	const (
		keyValue  = "./KeyInfo/EncryptedKey/CipherData/CipherValue"
		dataValue = "./CipherData/CipherValue"
		certValue = "./KeyInfo/EncryptedKey/KeyInfo/X509Data/X509Certificate"
	)
	key, cert := newKeyAndCert(t)
	plaintext := []byte(strings.Repeat("<a>hello</a>", 20))
	for cipherName, blockCipher := range map[string]BlockCipher{"GCM": AES256GCM, "CBC": AES128CBC} {
		for transportName, encrypter := range map[string]RSA{"OAEP": OAEP(), "OAEP_SHA256": OAEP_SHA256()} {
			encrypter.BlockCipher = blockCipher
			for layoutName, layout := range base64Layouts {
				t.Run(cipherName+"/"+transportName+"/"+layoutName, func(t *testing.T) {
					el, err := encrypter.Encrypt(cert, plaintext, nil)
					assert.NilError(t, err)
					for _, path := range []string{keyValue, dataValue, certValue} {
						setLayout(t, el, path, layout)
						got, err := Decrypt(key, el)
						assert.NilError(t, err, path)
						assert.Check(t, is.DeepEqual(got, plaintext), path)
					}
				})
			}
		}
	}

	// White space must not hide a changed ciphertext.
	for name, path := range map[string]string{"data": dataValue, "key": keyValue} {
		t.Run("modified "+name, func(t *testing.T) {
			encrypter := OAEP()
			encrypter.BlockCipher = AES256GCM
			el, err := encrypter.Encrypt(cert, plaintext, nil)
			assert.NilError(t, err)
			setLayout(t, el, path, func(s string) string {
				raw, err := base64.StdEncoding.DecodeString(s)
				assert.NilError(t, err)
				raw[len(raw)/2] ^= 1
				return base64Layouts["indented"](base64.StdEncoding.EncodeToString(raw))
			})
			got, err := Decrypt(key, el)
			assert.Check(t, err != nil)
			assert.Check(t, is.Len(got, 0))
		})
	}
}

func TestDecryptOAEPParamsWhitespace(t *testing.T) {
	const params = "./KeyInfo/EncryptedKey/EncryptionMethod/OAEPparams"
	key, _ := newKeyAndCert(t)
	opts := &rsa.OAEPOptions{Hash: crypto.SHA256, Label: []byte(strings.Repeat("label", 30))}
	for name, layout := range base64Layouts {
		el := oaepDocument(t, &key.PublicKey, algorithmRSAOAEP11, opts, SHA256.Algorithm(), "http://www.w3.org/2009/xmlenc11#mgf1sha256")
		setLayout(t, el, params, layout)
		got, err := Decrypt(key, el)
		assert.Check(t, err, name)
		assert.Check(t, is.Equal(string(got), "hello"), name)
	}
}

func TestDecryptMLKEMBase64Whitespace(t *testing.T) {
	data, err := os.ReadFile("testdata/mlkem_768.json")
	assert.NilError(t, err)
	var vector struct {
		Seed          []byte
		EncryptedData string
	}
	assert.NilError(t, json.Unmarshal(data, &vector))
	key, err := mlkem.NewDecapsulationKey768(vector.Seed)
	assert.NilError(t, err)
	for name, layout := range base64Layouts {
		el := parseXML(t, vector.EncryptedData)
		setLayout(t, el, "./CipherData/CipherValue", layout)
		setLayout(t, el, ".//EncryptedKey/CipherData/CipherValue", layout)
		setLayout(t, el, ".//HKDFParams/Info", layout)
		got, err := decryptMLKEM(key, el)
		assert.Check(t, err, name)
		assert.Check(t, is.Equal(string(got), "<secret/>"), name)
	}
}
