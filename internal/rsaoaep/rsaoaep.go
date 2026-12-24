// Package rsaoaep chooses RSA-OAEP key transport that suits the
// EncryptionMethods in the metadata of the entity to encrypt to.
package rsaoaep

import (
	"github.com/crewjam/saml/xmlenc"
)

// The identifiers of the two forms of RSA-OAEP (XML Encryption 1.1 §5.5.2).
const (
	// MGF1P always uses MGF1 with SHA-1.
	MGF1P = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"
	// OAEP11 states its mask generation function.
	OAEP11 = "http://www.w3.org/2009/xmlenc11#rsa-oaep"
)

// MGFDigests maps the identifiers of mask generation functions to those of
// the digest algorithms they use.
var MGFDigests = map[string]string{
	"http://www.w3.org/2009/xmlenc11#mgf1sha1":   xmlenc.SHA1.Algorithm(),
	"http://www.w3.org/2009/xmlenc11#mgf1sha256": xmlenc.SHA256.Algorithm(),
	"http://www.w3.org/2009/xmlenc11#mgf1sha384": xmlenc.SHA384.Algorithm(),
	"http://www.w3.org/2009/xmlenc11#mgf1sha512": xmlenc.SHA512.Algorithm(),
}

// MGF returns the identifier of the mask generation function that uses
// digest, or "" if there is none.
func MGF(digest string) string {
	for mgf, d := range MGFDigests {
		if d == digest {
			return mgf
		}
	}
	return ""
}

// Encrypter returns an Encrypter for an EncryptionMethod with this
// algorithm, digest method and mask generation function, and reports whether
// there is one that allowed permits. digest and mgf are "" if they are not
// stated, which says nothing about what is supported (Metadata Profile for
// Algorithm Support §2.5). It then uses the first digest allowed: SHA-1 for
// MGF1P, which all implementations support, and SHA-256 for OAEP11.
//
// With OAEP11, it uses one digest for both purposes, as package xmlenc
// does, so there is no Encrypter if the two stated differ.
func Encrypter(algorithm, digest, mgf string, allowed func(algorithm, digest string) bool) (xmlenc.RSA, bool) {
	var encrypter xmlenc.RSA
	var digests []xmlenc.DigestMethod
	mgfDigest := MGFDigests[mgf]
	switch algorithm {
	case MGF1P:
		if mgf != "" && mgfDigest != xmlenc.SHA1.Algorithm() {
			return xmlenc.RSA{}, false
		}
		mgfDigest = "" // It does not limit the digest.
		encrypter = xmlenc.OAEP()
		digests = []xmlenc.DigestMethod{xmlenc.SHA1, xmlenc.SHA256, xmlenc.SHA384, xmlenc.SHA512}
	case OAEP11:
		if mgf != "" && mgfDigest == "" {
			return xmlenc.RSA{}, false
		}
		encrypter = xmlenc.OAEP_SHA256()
		digests = []xmlenc.DigestMethod{xmlenc.SHA256, xmlenc.SHA384, xmlenc.SHA512, xmlenc.SHA1}
	}
	for _, d := range digests {
		if (digest == "" || digest == d.Algorithm()) && (mgfDigest == "" || mgfDigest == d.Algorithm()) && allowed(algorithm, d.Algorithm()) {
			encrypter.DigestMethod = d
			return encrypter, true
		}
	}
	return xmlenc.RSA{}, false
}
