package xmldsig

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"testing"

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

type failingSigner struct{ crypto.Signer }

func (failingSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, io.ErrUnexpectedEOF
}

func TestNewSigningContext(t *testing.T) {
	if _, err := NewSigningContext(nil, nil, dsig.RSASHA256SignatureMethod, false); err == nil {
		t.Error("a nil signer was accepted")
	}

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := NewSigningContext(failingSigner{ecKey}, nil, dsig.ECDSASHA256SignatureMethod, false)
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
	ctx, err = NewSigningContext(rsaKey, nil, dsig.RSASHA256SignatureMethod, false)
	if err != nil {
		t.Fatal(err)
	}
	if sig, err := SignDetached(ctx, "x"); err != nil || len(sig) != 256 {
		t.Errorf("an RSA signature is %d bytes (%v), want 256", len(sig), err)
	}
}
