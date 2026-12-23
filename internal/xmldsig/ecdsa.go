// Package xmldsig holds what the packages of this module need for XML
// signatures beyond what goxmldsig does.
package xmldsig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// An ECDSA signature is a pair of integers, r and s. Go encodes it as an
// ASN.1 DER SEQUENCE, and so does goxmldsig (as of 1.6.1). XML Signature 1.1 §6.4.3 asks
// for the concatenation of r and s, each padded to the size of the order of
// the curve. The functions here convert between the two.

// maxRawSize is the size of the largest r||s: that of the P-521 curve.
const maxRawSize = 2 * 66

type ecdsaSignature struct{ R, S *big.Int }

// parseDER decodes sig if it is an ECDSA signature in DER.
func parseDER(sig []byte) (ecdsaSignature, bool) {
	var v ecdsaSignature
	rest, err := asn1.Unmarshal(sig, &v)
	return v, err == nil && len(rest) == 0 && v.R.Sign() > 0 && v.S.Sign() > 0
}

// ECDSAToDER returns sig, an ECDSA signature encoded either as DER or as
// r||s, encoded as DER, which x509.Certificate.CheckSignature expects. It
// returns anything else unchanged, which then fails verification.
//
// An r||s that is also a well-formed DER encoding is taken for DER. That
// takes a signature whose first bytes all have certain values, which does
// not happen by chance, and it only makes verification fail.
func ECDSAToDER(sig []byte) []byte {
	if _, ok := parseDER(sig); ok {
		return sig
	}
	if len(sig) == 0 || len(sig)%2 != 0 || len(sig) > maxRawSize {
		return sig
	}
	half := len(sig) / 2
	der, err := asn1.Marshal(ecdsaSignature{
		R: new(big.Int).SetBytes(sig[:half]),
		S: new(big.Int).SetBytes(sig[half:]),
	})
	if err != nil {
		return sig
	}
	return der
}

// ecdsaToRaw returns der, an ECDSA signature by pub in DER, as r||s.
func ecdsaToRaw(der []byte, pub *ecdsa.PublicKey) ([]byte, error) {
	v, ok := parseDER(der)
	if !ok {
		return nil, errors.New("the ECDSA signer did not return an ASN.1 DER signature")
	}
	size := (pub.Params().N.BitLen() + 7) / 8
	if v.R.BitLen() > 8*size || v.S.BitLen() > 8*size {
		return nil, fmt.Errorf("the ECDSA signature is too large for curve %s", pub.Params().Name)
	}
	raw := make([]byte, 2*size)
	v.R.FillBytes(raw[:size])
	v.S.FillBytes(raw[size:])
	return raw, nil
}

// IsECDSA reports whether algorithm is an ECDSA signature algorithm.
func IsECDSA(algorithm x509.SignatureAlgorithm) bool {
	switch algorithm {
	case x509.ECDSAWithSHA1, x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512:
		return true
	}
	return false
}

// isECDSAMethod reports whether method identifies an ECDSA signature
// algorithm.
func isECDSAMethod(method string) bool {
	switch method {
	case dsig.ECDSASHA1SignatureMethod, dsig.ECDSASHA256SignatureMethod,
		dsig.ECDSASHA384SignatureMethod, dsig.ECDSASHA512SignatureMethod:
		return true
	}
	return false
}

// rawECDSASigner is a crypto.Signer for an ECDSA key that returns r||s.
type rawECDSASigner struct {
	crypto.Signer
	pub *ecdsa.PublicKey
}

func (s rawECDSASigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	der, err := s.Signer.Sign(rand, digest, opts)
	if err != nil {
		return nil, err
	}
	return ecdsaToRaw(der, s.pub)
}

// ECDSAEncoding is a saml.ECDSASignatureEncoding, and has the same values.
type ECDSAEncoding int

// The encodings of ECDSA signatures.
const (
	ECDSADefault ECDSAEncoding = iota // DER
	ECDSADER
	ECDSARaw // r||s
)

// NewSigningContext returns a SigningContext that signs with signer and
// method, and places certs, DER-encoded certificates with that of signer
// first, in the KeyInfo of each signature. It uses exclusive
// canonicalization.
//
// Signatures made with an ECDSA key are encoded as encoding says.
func NewSigningContext(signer crypto.Signer, certs [][]byte, method string, encoding ECDSAEncoding) (SigningContext, error) {
	if encoding < ECDSADefault || encoding > ECDSARaw {
		return nil, fmt.Errorf("invalid ECDSA signature encoding %d", encoding)
	}
	if signer == nil {
		return nil, errors.New("cannot sign without a key")
	}
	if IsMLDSAMethod(method) {
		return newMLDSASigningContext(signer, certs, method)
	}
	if encoding == ECDSARaw {
		if pub, ok := signer.Public().(*ecdsa.PublicKey); ok {
			signer = rawECDSASigner{signer, pub}
		}
	}
	ctx, err := dsig.NewSigningContext(signer, certs)
	if err != nil {
		return nil, err
	}
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if err := ctx.SetSignatureMethod(method); err != nil {
		return nil, err
	}
	return ctx, nil
}

// SignDetached signs content with ctx for a binding that carries a detached
// signature, HTTP-Redirect or HTTP-POST-SimpleSign.
//
// An ECDSA signature is encoded as DER, whatever the encoding ctx uses.
// saml-bindings-2.0-os does not say which encoding to use, and OpenSAML
// makes and accepts only DER for these bindings.
func SignDetached(ctx SigningContext, content string) ([]byte, error) {
	sig, err := ctx.SignString(content)
	if err != nil {
		return nil, err
	}
	if isECDSAMethod(ctx.GetSignatureMethodIdentifier()) {
		sig = ECDSAToDER(sig)
	}
	return sig, nil
}

// validateECDSA returns what validate, a ValidationContext's Validate,
// returns for el, except that it verifies ECDSA signatures in either
// encoding. el is not modified.
//
// goxmldsig 1.6.1 verifies only DER. A later version may verify only r||s,
// and an application can use it without a change to this module, so el is
// validated with DER and, if that fails, with r||s. A SignatureValue is not
// covered by its own signature, and what it holds is still the same r and
// s, so this accepts nothing that the signer did not sign.
func validateECDSA(el *etree.Element, validate func(*etree.Element) (*etree.Element, error)) (*etree.Element, error) {
	der, isECDSA := reencodeSignature(el, ECDSAToDER)
	signed, err := validate(der)
	if err == nil || !isECDSA {
		return signed, err
	}
	raw, _ := reencodeSignature(el, ecdsaDERToPaddedRaw)
	if signed, rawErr := validate(raw); rawErr == nil {
		return signed, nil
	}
	return nil, err
}

// ecdsaDERToPaddedRaw returns sig, an ECDSA signature encoded either as DER
// or as r||s, as r||s. The curve is not known here, so r and s are padded
// to the size of the smallest supported curve that they fit. It returns
// anything else unchanged.
func ecdsaDERToPaddedRaw(sig []byte) []byte {
	v, ok := parseDER(sig)
	if !ok {
		return sig
	}
	for _, size := range []int{32, 48, 66} {
		if v.R.BitLen() <= 8*size && v.S.BitLen() <= 8*size {
			return append(v.R.FillBytes(make([]byte, size)), v.S.FillBytes(make([]byte, size))...)
		}
	}
	return sig
}

// reencodeSignature returns a copy of el in which the SignatureValue of the
// ds:Signature children that use ECDSA is changed with encode, and whether
// there are any. A Signature deeper in el is left alone: el's own signature
// covers it, so changing it would break that.
func reencodeSignature(el *etree.Element, encode func([]byte) []byte) (*etree.Element, bool) {
	el = el.Copy()
	found := false
	for _, sigEl := range el.SelectElements("Signature") {
		method := sigEl.FindElement("./SignedInfo/SignatureMethod")
		value := sigEl.SelectElement("SignatureValue")
		if method == nil || value == nil || !isECDSAMethod(method.SelectAttrValue("Algorithm", "")) {
			continue
		}
		sig, err := decodeBase64(value.Text())
		if err != nil {
			continue // goxmldsig reports it.
		}
		found = true
		value.SetText(base64.StdEncoding.EncodeToString(encode(sig)))
	}
	return el, found
}
