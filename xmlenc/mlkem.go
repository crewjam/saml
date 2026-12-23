package xmlenc

import (
	"crypto"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha512"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/beevik/etree"
)

// The identifiers of ML-KEM (FIPS 203), from
// draft-eastlake-rfc9231bis-xmlsec-uris-12 §3.6.9. They are experimental:
// see MLKEM.
const (
	MLKEM768Algorithm  = "http://www.w3.org/2026/08/xmldsig-more#ml-kem-768"
	MLKEM1024Algorithm = "http://www.w3.org/2026/08/xmldsig-more#ml-kem-1024"
)

const (
	xenc11Namespace     = "http://www.w3.org/2009/xmlenc11#"
	hkdfNamespace       = "http://www.w3.org/2021/04/xmldsig-more#"
	algorithmHKDF       = hkdfNamespace + "hkdf"
	algorithmHMACSHA384 = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha384"
	mlkemInfoLabel      = "github.com/crewjam/saml/xmlenc experimental ML-KEM 1"
	mlkemContentKeyLen  = 32
)

// MLKEM implements Encrypter with ML-KEM-768 or ML-KEM-1024 (FIPS 203),
// HKDF and AES-256-GCM.
//
// It is experimental, and probably interoperates with nothing but this
// package. The draft that defines the identifiers,
// draft-eastlake-rfc9231bis-xmlsec-uris-12, does not say how the content key
// is made from the ML-KEM shared secret, nor where the parameters for that
// go. Once it does, this package will change to match, without support for
// what it does now, which is:
//
//   - The xenc:EncryptedKey has the ML-KEM identifier as its
//     EncryptionMethod, and its CipherValue is the ML-KEM ciphertext, as the
//     draft says.
//   - The content key is not itself encrypted. It is the output of HKDF
//     (RFC 5869) with SHA-384 for the shared secret, without salt, 32 bytes
//     long.
//   - The EncryptionMethod has an xenc11:KeyDerivationMethod child with these
//     parameters, in the HKDFParams element of the draft (§3.8.1). The info
//     is a fixed label, the ML-KEM identifier and that of AES-256-GCM,
//     separated by zero bytes. Decryption requires exactly these.
//   - The content is encrypted with AES-256-GCM, always.
//
// Decrypt does not support it: see DecryptMLKEMKey.
type MLKEM struct {
	// Rand, if non-nil, is the source of the element IDs and the GCM nonce.
	// crypto/mlkem always uses the system's for the encapsulation.
	Rand io.Reader
}

// MLKEMAlgorithm returns the identifier of the algorithm of key, which must
// be an *mlkem.EncapsulationKey768 or an *mlkem.EncapsulationKey1024.
func MLKEMAlgorithm(key crypto.Encapsulator) (string, error) {
	switch key := key.(type) {
	case *mlkem.EncapsulationKey768:
		if key != nil {
			return MLKEM768Algorithm, nil
		}
	case *mlkem.EncapsulationKey1024:
		if key != nil {
			return MLKEM1024Algorithm, nil
		}
	}
	return "", ErrIncorrectKeyType("*mlkem.EncapsulationKey768 or *mlkem.EncapsulationKey1024")
}

func mlkemInfo(algorithm string) string {
	return strings.Join([]string{mlkemInfoLabel, algorithm, AES256GCM.Algorithm()}, "\x00")
}

func mlkemContentKey(sharedSecret []byte, algorithm string) ([]byte, error) {
	return hkdf.Key(sha512.New384, sharedSecret, nil, mlkemInfo(algorithm), mlkemContentKeyLen)
}

// Encrypt implements Encrypter. key must be an *mlkem.EncapsulationKey768 or
// an *mlkem.EncapsulationKey1024. nonce should be nil (see GCM.Encrypt).
func (e MLKEM) Encrypt(key interface{}, plaintext []byte, nonce []byte) (*etree.Element, error) {
	encapsulator, _ := key.(crypto.Encapsulator)
	algorithm, err := MLKEMAlgorithm(encapsulator)
	if err != nil {
		return nil, err
	}
	sharedSecret, ciphertext := encapsulator.Encapsulate()
	contentKey, err := mlkemContentKey(sharedSecret, algorithm)
	if err != nil {
		return nil, err
	}

	randReader := randOrDefault(e.Rand)
	id := make([]byte, 16)
	if _, err := io.ReadFull(randReader, id); err != nil {
		return nil, err
	}
	keyInfoEl := etree.NewElement("ds:KeyInfo")
	keyInfoEl.CreateAttr("xmlns:ds", "http://www.w3.org/2000/09/xmldsig#")
	encryptedKeyEl := keyInfoEl.CreateElement("xenc:EncryptedKey")
	encryptedKeyEl.CreateAttr("Id", fmt.Sprintf("_%x", id))
	encryptedKeyEl.CreateAttr("xmlns:xenc", "http://www.w3.org/2001/04/xmlenc#")
	methodEl := encryptedKeyEl.CreateElement("xenc:EncryptionMethod")
	methodEl.CreateAttr("Algorithm", algorithm)
	derivationEl := methodEl.CreateElement("xenc11:KeyDerivationMethod")
	derivationEl.CreateAttr("xmlns:xenc11", xenc11Namespace)
	derivationEl.CreateAttr("Algorithm", algorithmHKDF)
	paramsEl := derivationEl.CreateElement("dsig-more:HKDFParams")
	paramsEl.CreateAttr("xmlns:dsig-more", hkdfNamespace)
	paramsEl.CreateElement("dsig-more:PRF").CreateAttr("Algorithm", algorithmHMACSHA384)
	paramsEl.CreateElement("dsig-more:Info").SetText(base64.StdEncoding.EncodeToString([]byte(mlkemInfo(algorithm))))
	paramsEl.CreateElement("dsig-more:KeyLength").SetText(strconv.Itoa(mlkemContentKeyLen))
	encryptedKeyEl.CreateElement("xenc:CipherData").CreateElement("xenc:CipherValue").
		SetText(base64.StdEncoding.EncodeToString(ciphertext))

	encryptedDataEl, err := AES256GCM.(GCM).encryptWithRand(randReader, contentKey, plaintext, nonce)
	if err != nil {
		return nil, err
	}
	encryptedDataEl.InsertChildAt(encryptedDataEl.SelectElement("CipherData").Index(), keyInfoEl)
	return encryptedDataEl, nil
}

// DecryptMLKEMKey returns the content key that encryptedKeyEl, an
// xenc:EncryptedKey made by MLKEM.Encrypt, stands for. key is the private
// key, such as an *mlkem.DecapsulationKey1024. The content key is a []byte
// for AES256GCM.Decrypt. encryptedKeyEl must be in its place in the
// document: in the KeyInfo of the xenc:EncryptedData it is for, which must
// use AES-256-GCM, or beside it.
//
// ML-KEM does not detect a wrong key or a modified ciphertext. The content
// key is then a wrong one, and decrypting the content with it fails.
//
// Decrypt does not call it, so that ML-KEM, which is experimental, is only
// used where an application asks for it.
func DecryptMLKEMKey(key crypto.Decapsulator, encryptedKeyEl *etree.Element) ([]byte, error) {
	if key == nil {
		return nil, ErrIncorrectKeyType("an ML-KEM private key")
	}
	algorithm, err := MLKEMAlgorithm(key.Encapsulator())
	if err != nil {
		return nil, err
	}
	methodEl := encryptedKeyEl.SelectElement("EncryptionMethod")
	if methodEl == nil {
		return nil, ErrCannotFindRequiredElement("EncryptionMethod")
	}
	if got := methodEl.SelectAttrValue("Algorithm", ""); got != algorithm {
		return nil, fmt.Errorf("the EncryptedKey uses %q, and the key is for %s", got, algorithm)
	}
	if err := checkMLKEMDerivation(methodEl, algorithm); err != nil {
		return nil, err
	}
	if err := checkMLKEMContent(encryptedKeyEl); err != nil {
		return nil, err
	}
	ciphertext, err := getCiphertext(encryptedKeyEl)
	if err != nil {
		return nil, err
	}
	sharedSecret, err := key.Decapsulate(ciphertext)
	if err != nil {
		return nil, err
	}
	return mlkemContentKey(sharedSecret, algorithm)
}

// checkMLKEMDerivation returns an error unless methodEl, the
// EncryptionMethod of an EncryptedKey, has the key derivation parameters
// that MLKEM.Encrypt states for algorithm.
func checkMLKEMDerivation(methodEl *etree.Element, algorithm string) error {
	unsupported := errors.New("the ML-KEM EncryptedKey does not use the only supported key derivation: HKDF with SHA-384 and the parameters of this package")
	child := func(el *etree.Element, namespace, tag string) *etree.Element {
		children := el.ChildElements()
		if len(children) != 1 || children[0].Tag != tag || children[0].NamespaceURI() != namespace {
			return nil
		}
		return children[0]
	}
	derivationEl := child(methodEl, xenc11Namespace, "KeyDerivationMethod")
	if derivationEl == nil || derivationEl.SelectAttrValue("Algorithm", "") != algorithmHKDF {
		return unsupported
	}
	paramsEl := child(derivationEl, hkdfNamespace, "HKDFParams")
	if paramsEl == nil {
		return unsupported
	}
	params := paramsEl.ChildElements()
	if len(params) != 3 || params[0].Tag != "PRF" || params[1].Tag != "Info" || params[2].Tag != "KeyLength" {
		return unsupported
	}
	info, err := base64.StdEncoding.DecodeString(strings.TrimSpace(params[1].Text()))
	if err != nil || string(info) != mlkemInfo(algorithm) ||
		params[0].SelectAttrValue("Algorithm", "") != algorithmHMACSHA384 ||
		strings.TrimSpace(params[2].Text()) != strconv.Itoa(mlkemContentKeyLen) {
		return unsupported
	}
	return nil
}

// checkMLKEMContent returns an error unless every xenc:EncryptedData that
// encryptedKeyEl may be for uses AES-256-GCM. Otherwise a sender could
// relabel the content as AES-CBC, which has no integrity check.
func checkMLKEMContent(encryptedKeyEl *etree.Element) error {
	parent := encryptedKeyEl.Parent()
	if parent == nil {
		return ErrCannotFindRequiredElement("EncryptedData")
	}
	contents := parent.SelectElements("EncryptedData")
	if parent.Tag == "KeyInfo" && parent.Parent() != nil && parent.Parent().Tag == "EncryptedData" {
		contents = []*etree.Element{parent.Parent()}
	}
	if len(contents) == 0 {
		return ErrCannotFindRequiredElement("EncryptedData")
	}
	for _, contentEl := range contents {
		algorithm := ""
		if methodEl := contentEl.SelectElement("EncryptionMethod"); methodEl != nil {
			algorithm = methodEl.SelectAttrValue("Algorithm", "")
		}
		if algorithm != AES256GCM.Algorithm() {
			return fmt.Errorf("content encrypted with an ML-KEM key must use %s, not %q", AES256GCM.Algorithm(), algorithm)
		}
	}
	return nil
}

// The object identifiers of ML-KEM public keys (RFC 9935).
var (
	oidMLKEM768  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	oidMLKEM1024 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}
)

type subjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// MarshalMLKEMPublicKey returns the DER encoding of the X.509
// SubjectPublicKeyInfo of key (RFC 9935), an *mlkem.EncapsulationKey768 or
// an *mlkem.EncapsulationKey1024.
func MarshalMLKEMPublicKey(key crypto.Encapsulator) ([]byte, error) {
	algorithm, err := MLKEMAlgorithm(key)
	if err != nil {
		return nil, err
	}
	oid := oidMLKEM768
	if algorithm == MLKEM1024Algorithm {
		oid = oidMLKEM1024
	}
	raw := key.Bytes()
	return asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: oid},
		PublicKey: asn1.BitString{Bytes: raw, BitLength: 8 * len(raw)},
	})
}

// ParseMLKEMPublicKey parses der, the X.509 SubjectPublicKeyInfo of an
// ML-KEM-768 or ML-KEM-1024 public key. It returns ErrAlgorithmNotImplemented
// if it is for another kind of key.
func ParseMLKEMPublicKey(der []byte) (crypto.Encapsulator, error) {
	var info subjectPublicKeyInfo
	if rest, err := asn1.Unmarshal(der, &info); err != nil {
		return nil, fmt.Errorf("cannot parse public key: %w", err)
	} else if len(rest) != 0 {
		return nil, errors.New("cannot parse public key: trailing data")
	}
	oid := info.Algorithm.Algorithm
	if !oid.Equal(oidMLKEM768) && !oid.Equal(oidMLKEM1024) {
		return nil, ErrAlgorithmNotImplemented("public key " + oid.String())
	}
	if len(info.Algorithm.Parameters.FullBytes) != 0 || info.PublicKey.BitLength%8 != 0 {
		return nil, errors.New("cannot parse ML-KEM public key: invalid encoding")
	}
	if oid.Equal(oidMLKEM768) {
		key, err := mlkem.NewEncapsulationKey768(info.PublicKey.Bytes)
		if err != nil {
			return nil, err
		}
		return key, nil
	}
	key, err := mlkem.NewEncapsulationKey1024(info.PublicKey.Bytes)
	if err != nil {
		return nil, err
	}
	return key, nil
}
