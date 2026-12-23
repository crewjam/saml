package xmldsig

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"io"
	"math/big"
	"testing"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

func TestECDSAEncodings(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		t.Run(curve.Params().Name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			size := (curve.Params().N.BitLen() + 7) / 8
			// Enough signatures that some r or s has a leading zero byte,
			// which r||s keeps and DER drops.
			digest := make([]byte, 32)
			for i := range 600 {
				digest[0], digest[1] = byte(i), byte(i>>8)
				der, err := ecdsa.SignASN1(rand.Reader, key, digest)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := ecdsaToRaw(der, &key.PublicKey)
				if err != nil {
					t.Fatal(err)
				}
				if len(raw) != 2*size {
					t.Fatalf("r||s is %d bytes, want %d", len(raw), 2*size)
				}
				if got := ECDSAToDER(raw); !bytes.Equal(got, der) {
					t.Fatalf("ECDSAToDER(r||s) = %x, want %x", got, der)
				}
				if got := ECDSAToDER(der); !bytes.Equal(got, der) {
					t.Fatalf("ECDSAToDER(DER) = %x, want it unchanged", got)
				}
			}
		})
	}
}

func TestECDSAToDERLeavesGarbageAlone(t *testing.T) {
	for _, sig := range [][]byte{nil, {1}, {1, 2, 3}, make([]byte, maxRawSize+2)} {
		if got := ECDSAToDER(sig); !bytes.Equal(got, sig) {
			t.Errorf("ECDSAToDER(%x) = %x, want it unchanged", sig, got)
		}
	}
}

func TestECDSAToRawRefusesBadSignatures(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ecdsaToRaw([]byte("not DER"), &key.PublicKey); err == nil {
		t.Error("a signature that is not DER was accepted")
	}
	der := ECDSAToDER(bytes.Repeat([]byte{0xff}, 132))
	small, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ecdsaToRaw(der, &small.PublicKey); err == nil {
		t.Error("a signature too large for the curve was accepted")
	}
}

// Validate works whichever encoding goxmldsig verifies.
func TestValidateECDSA(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cert := &x509.Certificate{PublicKey: &key.PublicKey, PublicKeyAlgorithm: x509.ECDSA}
		content := []byte("content")
		digest := sha256.Sum256(content)
		der, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		raw, err := ecdsaToRaw(der, &key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		forged := bytes.Clone(raw)
		forged[5] ^= 1

		// verifier returns a stand-in for ValidationContext.Validate.
		verifier := func(onlyRaw bool) func(*etree.Element) (*etree.Element, error) {
			return func(el *etree.Element) (*etree.Element, error) {
				sig, err := base64.StdEncoding.DecodeString(el.FindElement("./Signature/SignatureValue").Text())
				if err != nil {
					return nil, err
				}
				if onlyRaw {
					half := len(sig) / 2
					sig, err = asn1.Marshal(ecdsaSignature{new(big.Int).SetBytes(sig[:half]), new(big.Int).SetBytes(sig[half:])})
					if err != nil {
						return nil, err
					}
				}
				return el, cert.CheckSignature(x509.ECDSAWithSHA256, content, sig)
			}
		}
		for _, onlyRaw := range []bool{false, true} {
			for name, sig := range map[string][]byte{"DER": der, "r||s": raw, "forged": forged} {
				value := base64.StdEncoding.EncodeToString(sig)
				el := etree.NewElement("Foo")
				sigEl := el.CreateElement("Signature")
				sigEl.CreateElement("SignedInfo").CreateElement("SignatureMethod").CreateAttr("Algorithm", dsig.ECDSASHA256SignatureMethod)
				// XML Schema allows white space in base64Binary.
				value = "\n    " + value[:40] + "\n    " + value[40:] + "\n  "
				sigEl.CreateElement("SignatureValue").SetText(value)
				_, err := validateECDSA(el, verifier(onlyRaw))
				if (err == nil) != (name != "forged") {
					t.Errorf("%s, %s, verifier takes only r||s = %v: err = %v", curve.Params().Name, name, onlyRaw, err)
				}
				if got := sigEl.SelectElement("SignatureValue").Text(); got != value {
					t.Errorf("Validate modified its argument: %q", got)
				}
			}
		}
	}
}

type failingSigner struct{ crypto.Signer }

func (failingSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, io.ErrUnexpectedEOF
}

func TestNewSigningContext(t *testing.T) {
	if _, err := NewSigningContext(nil, nil, dsig.RSASHA256SignatureMethod, ECDSARaw); err == nil {
		t.Error("a nil signer was accepted")
	}
	for _, encoding := range []ECDSAEncoding{-1, ECDSARaw + 1} {
		if _, err := NewSigningContext(failingSigner{}, nil, dsig.ECDSASHA256SignatureMethod, encoding); err == nil {
			t.Errorf("encoding %d was accepted", encoding)
		}
	}

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := NewSigningContext(failingSigner{ecKey}, nil, dsig.ECDSASHA256SignatureMethod, ECDSARaw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignDetached(ctx, "x"); err != io.ErrUnexpectedEOF {
		t.Errorf("err = %v, want the signer's error", err)
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ctx, err = NewSigningContext(rsaKey, nil, dsig.RSASHA256SignatureMethod, ECDSARaw)
	if err != nil {
		t.Fatal(err)
	}
	if sig, err := SignDetached(ctx, "x"); err != nil || len(sig) != 256 {
		t.Errorf("an RSA signature is %d bytes (%v), want 256", len(sig), err)
	}
}
