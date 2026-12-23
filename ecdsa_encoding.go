package saml

import "github.com/crewjam/saml/internal/xmldsig"

// ECDSASignatureEncoding is how the SignatureValue of an XML signature made
// with an ECDSA key is encoded. Either encoding is always accepted. The
// setting does not affect RSA keys, nor the signatures of the HTTP-Redirect
// and HTTP-POST-SimpleSign bindings, which are always sent as DER.
type ECDSASignatureEncoding int

const (
	// ECDSASignatureDefault is ECDSASignatureDER. A later version may
	// change it to ECDSASignatureXMLDSig; to not be affected, set one of
	// those.
	ECDSASignatureDefault ECDSASignatureEncoding = iota

	// ECDSASignatureDER is ASN.1 DER. It does not conform to XML Signature
	// 1.1 §6.4.3, but is what goxmldsig and ruby-saml verify, and the only
	// encoding that versions of this module up to 0.6.5 do.
	ECDSASignatureDER

	// ECDSASignatureXMLDSig is the concatenation of r and s, as XML
	// Signature 1.1 §6.4.3 requires. This is what implementations that
	// follow it verify, such as libxmlsec and the one in Java.
	ECDSASignatureXMLDSig
)

// ecdsaEncodingFor returns the encoding of the ECDSA signatures of messages
// for the service provider whose metadata is peer, or of what is not for
// one in particular if peer is nil.
func (idp *IdentityProvider) ecdsaEncodingFor(peer *EntityDescriptor) xmldsig.ECDSAEncoding {
	if peer != nil && idp.ECDSASignatureEncodingFor != nil {
		if encoding := idp.ECDSASignatureEncodingFor(peer); encoding != ECDSASignatureDefault {
			return xmldsig.ECDSAEncoding(encoding)
		}
	}
	return xmldsig.ECDSAEncoding(idp.ECDSASignatureEncoding)
}
