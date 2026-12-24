package saml

import (
	"crypto"
	"crypto/mlkem"
	"crypto/x509"
	"encoding/xml"
	"net/http"
	"testing"

	"github.com/beevik/etree"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/crewjam/saml/xmlenc"
)

var allowMLKEM = &AlgorithmPolicy{AllowExperimentalMLKEM: true}

func mlkemTestKeys(t *testing.T, n int) []crypto.Decapsulator {
	t.Helper()
	keys := make([]crypto.Decapsulator, n)
	for i := range keys {
		key, err := mlkem.GenerateKey1024()
		assert.NilError(t, err)
		keys[i] = key
	}
	return keys
}

func keyAlgorithmOf(el *etree.Element) string {
	return el.FindElement(".//EncryptedKey/EncryptionMethod").SelectAttrValue("Algorithm", "")
}

func TestMLKEMMetadata(t *testing.T) {
	keys := mlkemTestKeys(t, 2)
	rsaKey, cert := rsaTestKey(t)
	sp := &ServiceProvider{Key: rsaKey, Certificate: cert, ExperimentalMLKEMKeys: keys, AlgorithmPolicy: allowMLKEM}
	kds := sp.Metadata().SPSSODescriptors[0].KeyDescriptors
	assert.Assert(t, is.Len(kds, 2))
	// The certificate comes first, for peers that use the first key.
	assert.Check(t, is.Len(kds[0].KeyInfo.X509Data.X509Certificates, 1))
	buf, err := xml.Marshal(kds[1])
	assert.NilError(t, err)
	assert.Check(t, !is.Contains(string(buf), "X509Data")().Success(), "%s", buf)
	var parsed KeyDescriptor
	assert.NilError(t, xml.Unmarshal(buf, &parsed))
	key, algorithm, err := parseMLKEMKey(parsed.KeyInfo.DEREncodedKeyValue)
	assert.NilError(t, err)
	assert.Check(t, is.Equal(algorithm, xmlenc.MLKEM1024Algorithm))
	assert.Check(t, is.DeepEqual(key.Bytes(), keys[0].Encapsulator().Bytes()))
	assert.Check(t, is.Equal(parsed.EncryptionMethods[0].Algorithm, algorithm))

	idp := &IdentityProvider{Key: rsaKey, Certificate: cert, ExperimentalMLKEMKeys: keys, AlgorithmPolicy: allowMLKEM}
	assert.Check(t, is.Len(idp.Metadata().IDPSSODescriptors[0].KeyDescriptors, 3))

	for _, policy := range []*AlgorithmPolicy{
		nil, {},
		{AllowExperimentalMLKEM: true, KeyTransports: []string{xmlenc.MLKEM768Algorithm}},
		{AllowExperimentalMLKEM: true, KeyTransportDigests: []string{xmlenc.SHA256.Algorithm()}},
		{AllowExperimentalMLKEM: true, BlockCiphers: []string{xmlenc.AES128GCM.Algorithm()}},
	} {
		sp.AlgorithmPolicy = policy
		assert.Check(t, is.Len(sp.Metadata().SPSSODescriptors[0].KeyDescriptors, 1), "%+v", policy)
	}
}

func TestMLKEMEncryptionRecipient(t *testing.T) {
	keys := mlkemTestKeys(t, 1)
	rsaKey, cert := rsaTestKey(t)
	sp := &ServiceProvider{Key: rsaKey, Certificate: cert, ExperimentalMLKEMKeys: keys, AlgorithmPolicy: allowMLKEM}
	kds := sp.Metadata().SPSSODescriptors[0].KeyDescriptors
	chooseRSA := func([]EncryptionMethod, *x509.Certificate) (xmlenc.Encrypter, error) { return xmlenc.OAEP(), nil }

	encrypter, got, err := allowMLKEM.encryptionRecipient(kds, chooseRSA)
	assert.NilError(t, err)
	assert.Check(t, got == nil)
	_, isMLKEM := encrypter.(mlkemEncrypter)
	assert.Check(t, isMLKEM)

	// The metadata alone does not select ML-KEM.
	for _, policy := range []*AlgorithmPolicy{nil, {}} {
		encrypter, got, err = policy.encryptionRecipient(kds, chooseRSA)
		assert.NilError(t, err)
		assert.Check(t, got.Equal(cert))
		_, isMLKEM = encrypter.(mlkemEncrypter)
		assert.Check(t, !isMLKEM)

		// If there is nothing else, it must not look as if there were no key.
		_, _, err = policy.encryptionRecipient(kds[1:], chooseRSA)
		assert.Check(t, is.ErrorIs(err, ErrUnsupported))
	}
}

// Decrypting must find the right key even though ML-KEM does not tell a
// wrong one, and must be enabled.
func TestMLKEMDecryption(t *testing.T) {
	keys := mlkemTestKeys(t, 3)
	encryptedID, err := encryptIdentifier((&NameID{Value: "alice"}).Element(), nil, mlkemEncrypter{key: keys[2].Encapsulator()}, allowMLKEM)
	assert.NilError(t, err)
	rsaKey, _ := rsaTestKey(t)
	sp := &ServiceProvider{Key: rsaKey, ExperimentalMLKEMKeys: keys, AlgorithmPolicy: allowMLKEM}
	el, err := sp.decryptElement(encryptedID)
	assert.NilError(t, err)
	assert.Check(t, is.Equal(el.Text(), "alice"))

	for _, policy := range []*AlgorithmPolicy{nil, {}, CNSA1AlgorithmPolicy()} {
		sp.AlgorithmPolicy = policy
		_, err = sp.decryptElement(encryptedID)
		assert.Check(t, err != nil, "%+v", policy)
	}
	sp.AlgorithmPolicy = allowMLKEM
	sp.ExperimentalMLKEMKeys = keys[:2]
	_, err = sp.decryptElement(encryptedID)
	assert.Check(t, err != nil, "without the key")

	// The content cannot be relabeled as AES-CBC.
	sp.ExperimentalMLKEMKeys = keys
	encryptedID.FindElement("./EncryptedData/EncryptionMethod").CreateAttr("Algorithm", xmlenc.AES256CBC.Algorithm())
	_, err = sp.decryptElement(encryptedID)
	assert.Check(t, err != nil)
}

// Single logout with NameIDs encrypted with ML-KEM, from the SP.
func TestMLKEMSPLogout(t *testing.T) {
	test := newSLOTest(t)
	test.IDP.ExperimentalMLKEMKeys = mlkemTestKeys(t, 2)
	test.IDP.AlgorithmPolicy, test.SP.AlgorithmPolicy = allowMLKEM, allowMLKEM
	test.SP.IDPMetadata = test.IDP.Metadata()
	test.SP.EncryptLogoutNameID = true
	req, err := test.SP.MakeLogoutRequest(test.IDP.LogoutURL.String(), sloTestNameID, WithSessionIndex(sloTestSessionIndex))
	assert.NilError(t, err)
	assert.Check(t, is.Equal(keyAlgorithmOf(req.EncryptedID), xmlenc.MLKEM1024Algorithm))
	resp, err := test.SP.ParseLogoutResponse(spRequestForResponse(t, test.serve(test.postRequest(t, req))), []string{req.ID})
	assert.NilError(t, err)
	assert.Check(t, is.Equal(StatusSuccess, resp.Status.StatusCode.Value))
}

// Single logout from the IdP, which keeps the NameIDs still to be sent in a
// cookie. That has room for one encrypted with ML-KEM-768 and none with
// ML-KEM-1024, unless LogoutStateKey encrypts the cookie as a whole.
func TestMLKEMIDPLogout(t *testing.T) {
	for _, stateKey := range [][]byte{nil, make([]byte, 32)} {
		pt := newPropagationTest(t)
		pt.idp.EncryptLogoutNameID = true
		pt.idp.AlgorithmPolicy = allowMLKEM
		pt.idp.LogoutStateKey = stateKey
		sps, keys, algorithm := pt.sps, mlkemTestKeys(t, 1), xmlenc.MLKEM1024Algorithm
		if stateKey == nil {
			key, err := mlkem.GenerateKey768()
			assert.NilError(t, err)
			sps, keys, algorithm = sps[len(sps)-2:], []crypto.Decapsulator{key}, xmlenc.MLKEM768Algorithm
		}
		withKey := sps[len(sps)-1]
		withKey.ExperimentalMLKEMKeys = keys
		withKey.AlgorithmPolicy = allowMLKEM
		pt.idp.ServiceProviderProvider = &mockServiceProviderProvider{
			GetServiceProviderFunc: func(_ *http.Request, id string) (*EntityDescriptor, error) { return pt.sp(id).Metadata(), nil },
		}
		pt.login(t, sps...)
		w := pt.run(t, pt.startLogout(propagationReturnURL))
		assert.Check(t, is.Equal(propagationReturnURL, w.Header().Get("Location")))
		for _, sp := range sps {
			reqs := pt.received[sp.MetadataURL.String()]
			assert.Assert(t, is.Len(reqs, 1))
			assert.Check(t, is.Equal("alice@example.com", reqs[0].NameID.Value))
			assert.Check(t, is.Equal(sp == withKey, keyAlgorithmOf(reqs[0].EncryptedID) == algorithm))
		}
	}
}
