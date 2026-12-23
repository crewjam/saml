//go:build go1.27

package xmldsig

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"fmt"
)

var mldsaAlgorithms = map[string]struct {
	params mldsa.Parameters
	x509   x509.SignatureAlgorithm
}{
	MLDSA44SignatureMethod: {mldsa.MLDSA44(), x509.MLDSA44},
	MLDSA65SignatureMethod: {mldsa.MLDSA65(), x509.MLDSA65},
	MLDSA87SignatureMethod: {mldsa.MLDSA87(), x509.MLDSA87},
}

// MLDSAMethod returns the signature method of pub if it is an ML-DSA key,
// or else "". Go supports ML-DSA from version 1.27.
func MLDSAMethod(pub crypto.PublicKey) string {
	if pub, ok := pub.(*mldsa.PublicKey); ok && pub != nil {
		for method, algorithm := range mldsaAlgorithms {
			if algorithm.params == pub.Parameters() {
				return method
			}
		}
	}
	return ""
}

// MLDSAX509Algorithm returns the x509 signature algorithm for method, if it
// is an ML-DSA one that this version of Go supports.
func MLDSAX509Algorithm(method string) (x509.SignatureAlgorithm, bool) {
	algorithm, ok := mldsaAlgorithms[method]
	return algorithm.x509, ok
}

// verifyMLDSA returns nil if sig is a signature of message by pub, which
// must be a key for method, with an empty context string.
func verifyMLDSA(pub crypto.PublicKey, method string, message, sig []byte) error {
	if MLDSAMethod(pub) != method {
		return fmt.Errorf("the certificate's key is not for %s", method)
	}
	return mldsa.Verify(pub.(*mldsa.PublicKey), message, sig, nil)
}
