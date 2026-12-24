package saml

import (
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/crewjam/saml/xmlenc"
)

// A key transport digest of SHA-384 may have the identifier of XML Encryption
// 1.1 §5.8.3 or that of RFC 4051. A policy treats them alike.
func TestAlgorithmPolicyKeyTransportSHA384Identifiers(t *testing.T) {
	const xmlencURI = "http://www.w3.org/2001/04/xmlenc#sha384"
	moreURI := xmlenc.SHA384.Algorithm()
	key, cert := rsaTestKey(t)
	encrypter := xmlenc.OAEP_SHA384()
	encrypter.BlockCipher = xmlenc.AES256GCM

	cnsa1 := CNSA1AlgorithmPolicy()
	cnsa1.MinRSAKeySize = 0
	for name, tc := range map[string]struct {
		policy *AlgorithmPolicy
		ok     bool
	}{
		"no policy":          {nil, true},
		"no list":            {&AlgorithmPolicy{}, true},
		"CNSA 1.0":           {cnsa1, true},
		"XML Encryption URI": {&AlgorithmPolicy{KeyTransportDigests: []string{xmlencURI}}, true},
		"RFC 4051 URI":       {&AlgorithmPolicy{KeyTransportDigests: []string{moreURI}}, true},
		"other digests":      {&AlgorithmPolicy{KeyTransportDigests: []string{xmlenc.SHA256.Algorithm(), xmlenc.SHA512.Algorithm()}}, false},
		"empty list":         {&AlgorithmPolicy{KeyTransportDigests: []string{}}, false},
	} {
		sp := &ServiceProvider{Key: key, Certificate: cert, AlgorithmPolicy: tc.policy}
		for _, uri := range []string{xmlencURI, moreURI} {
			el, err := encryptIdentifier((&NameID{Value: "alice"}).Element(), cert, encrypter, nil)
			assert.NilError(t, err)
			el.FindElement(".//EncryptedKey/EncryptionMethod/DigestMethod").CreateAttr("Algorithm", uri)
			_, err = sp.decryptElement(el)
			if tc.ok {
				assert.Check(t, err, "%s: %s", name, uri)
			} else {
				assert.Check(t, is.ErrorIs(err, ErrUnsupported), "%s: %s", name, uri)
			}
			assert.Check(t, is.Equal(tc.policy.CheckKeyTransport(algorithmRSAOAEP11, uri) == nil, tc.ok), "%s: %s", name, uri)
		}
	}

	// Allowing SHA-384 allows no other mask generation digest.
	el, err := encryptIdentifier((&NameID{Value: "alice"}).Element(), cert, encrypter, nil)
	assert.NilError(t, err)
	el.FindElement(".//EncryptedKey/EncryptionMethod/DigestMethod").CreateAttr("Algorithm", xmlencURI)
	el.FindElement(".//MGF").CreateAttr("Algorithm", "http://www.w3.org/2009/xmlenc11#mgf1sha1")
	_, err = (&ServiceProvider{Key: key, Certificate: cert, AlgorithmPolicy: cnsa1}).decryptElement(el)
	assert.Check(t, is.ErrorIs(err, ErrUnsupported), "SHA-1 mask generation")
}
