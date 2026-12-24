package saml

import (
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"os"

	"github.com/beevik/etree"

	"github.com/crewjam/saml/xmlenc"
)

// checkMLKEM returns an error if p does not allow encryption with
// xmlenc.MLKEM and algorithm, an ML-KEM identifier.
func (p *AlgorithmPolicy) checkMLKEM(algorithm string) error {
	if p == nil || !p.AllowExperimentalMLKEM {
		return classify(errors.New("ML-KEM is experimental and not enabled (see AlgorithmPolicy.AllowExperimentalMLKEM)"), ErrUnsupported)
	}
	if err := p.CheckKeyTransport(algorithm, xmlenc.SHA384.Algorithm()); err != nil {
		return err
	}
	return p.CheckBlockCipher(xmlenc.AES256GCM.Algorithm())
}

// mlkemEncrypter is an xmlenc.Encrypter for one ML-KEM key.
type mlkemEncrypter struct {
	xmlenc.MLKEM
	key crypto.Encapsulator
}

// Encrypt implements xmlenc.Encrypter. It encrypts to e.key, not to the key
// it is given.
func (e mlkemEncrypter) Encrypt(_ interface{}, plaintext []byte, nonce []byte) (*etree.Element, error) {
	return e.MLKEM.Encrypt(e.key, plaintext, nonce)
}

// encryptionRecipient returns how to encrypt to the entity that publishes
// keyDescriptors: an Encrypter and the certificate to give it. That is the
// first ML-KEM key that p allows, for which the certificate is nil, or else
// the certificate that encryptionKey returns, with the Encrypter that
// chooseRSA returns for the EncryptionMethods listed with it.
//
// It returns os.ErrNotExist if there is no key to encrypt to. If there is
// only an ML-KEM key that cannot be used, it returns another error, so that
// what was to be encrypted is not sent in the clear.
func (p *AlgorithmPolicy) encryptionRecipient(keyDescriptors []KeyDescriptor, chooseRSA func([]EncryptionMethod, *x509.Certificate) (xmlenc.Encrypter, error)) (xmlenc.Encrypter, *x509.Certificate, error) {
	var refused error
	for _, use := range []string{"encryption", ""} {
		for _, keyDescriptor := range keyDescriptors {
			encoded := whitespaceRegexp.ReplaceAllString(keyDescriptor.KeyInfo.DEREncodedKeyValue, "")
			if keyDescriptor.Use != use || encoded == "" {
				continue
			}
			key, algorithm, err := parseMLKEMKey(encoded)
			if err == nil {
				err = p.checkMLKEM(algorithm)
			}
			if err == nil {
				return mlkemEncrypter{key: key}, nil, nil
			}
			var otherKind xmlenc.ErrAlgorithmNotImplemented
			if refused == nil && !errors.As(err, &otherKind) {
				refused = fmt.Errorf("cannot use the ML-KEM key in the metadata: %w", err)
			}
		}
	}
	cert, methods, err := encryptionKey(keyDescriptors)
	if errors.Is(err, os.ErrNotExist) && refused != nil {
		return nil, nil, refused
	}
	if err != nil {
		return nil, nil, err
	}
	encrypter, err := chooseRSA(methods, cert)
	return encrypter, cert, err
}

func parseMLKEMKey(encoded string) (crypto.Encapsulator, string, error) {
	der, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, "", fmt.Errorf("cannot decode DEREncodedKeyValue: %w", err)
	}
	key, err := xmlenc.ParseMLKEMPublicKey(der)
	if err != nil {
		return nil, "", err
	}
	algorithm, err := xmlenc.MLKEMAlgorithm(key)
	return key, algorithm, err
}

// mlkemKeyDescriptors returns the KeyDescriptor that publishes the public
// key of the first of keys, or nil if there is none or p does not allow it.
func (p *AlgorithmPolicy) mlkemKeyDescriptors(keys []crypto.Decapsulator) []KeyDescriptor {
	if len(keys) == 0 || keys[0] == nil {
		return nil
	}
	key := keys[0].Encapsulator()
	algorithm, err := xmlenc.MLKEMAlgorithm(key)
	if err != nil || p.checkMLKEM(algorithm) != nil {
		return nil
	}
	der, err := xmlenc.MarshalMLKEMPublicKey(key)
	if err != nil {
		return nil
	}
	return []KeyDescriptor{{
		Use:     "encryption",
		KeyInfo: KeyInfo{DEREncodedKeyValue: base64.StdEncoding.EncodeToString(der)},
		EncryptionMethods: []EncryptionMethod{
			{Algorithm: algorithm},
			{Algorithm: xmlenc.AES256GCM.Algorithm()},
		},
	}}
}

// appendMLKEMKeys appends keys, the ExperimentalMLKEMKeys of a provider, to
// its decryption keys.
func appendMLKEMKeys(to []namedDecryptionKey, keys []crypto.Decapsulator) []namedDecryptionKey {
	for i, key := range keys {
		if key != nil {
			to = append(to, namedDecryptionKey{fmt.Sprintf("ExperimentalMLKEMKeys[%d]", i), key})
		}
	}
	return to
}
