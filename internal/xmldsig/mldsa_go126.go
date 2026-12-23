//go:build !go1.27

package xmldsig

import (
	"crypto"
	"crypto/x509"
	"errors"
)

// MLDSAMethod returns the signature method of pub if it is an ML-DSA key,
// or else "". Go supports ML-DSA from version 1.27.
func MLDSAMethod(crypto.PublicKey) string { return "" }

// MLDSAX509Algorithm returns the x509 signature algorithm for method, if it
// is an ML-DSA one that this version of Go supports.
func MLDSAX509Algorithm(string) (x509.SignatureAlgorithm, bool) {
	return x509.UnknownSignatureAlgorithm, false
}

func verifyMLDSA(crypto.PublicKey, string, []byte, []byte) error {
	return errors.New("ML-DSA needs a program built with Go 1.27 or later")
}
