package xmldsig

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/russellhaering/goxmldsig/etreeutils"
)

// ML-DSA (FIPS 204) signatures follow draft-eastlake-rfc9231bis-xmlsec-uris-12
// §3.3.15 and §3.3.17. goxmldsig cannot make or verify them: it signs a
// digest, where ML-DSA signs the message, and it refuses algorithms it does
// not know. So this file has goxmldsig process everything but the signature
// itself.

// moreNamespace is the namespace of the identifiers and elements that the
// draft adds.
const moreNamespace = "http://www.w3.org/2026/08/xmldsig-more#"

// The identifiers of the ML-DSA signature algorithms.
const (
	MLDSA44SignatureMethod = moreNamespace + "ml-dsa-44"
	MLDSA65SignatureMethod = moreNamespace + "ml-dsa-65"
	MLDSA87SignatureMethod = moreNamespace + "ml-dsa-87"
)

// mldsaDigests has, for each ML-DSA signature method, the hash that the
// signatures made with it use for what they reference: one with about the
// same collision resistance.
var mldsaDigests = map[string]crypto.Hash{
	MLDSA44SignatureMethod: crypto.SHA256,
	MLDSA65SignatureMethod: crypto.SHA384,
	MLDSA87SignatureMethod: crypto.SHA512,
}

// IsMLDSAMethod reports whether method identifies ML-DSA.
func IsMLDSAMethod(method string) bool { return mldsaDigests[method] != 0 }

// SigningContext makes signatures. A *dsig.SigningContext is one.
type SigningContext interface {
	// ConstructSignature returns a ds:Signature for el.
	ConstructSignature(el *etree.Element, enveloped bool) (*etree.Element, error)
	// SignEnveloped returns a copy of el with a ds:Signature as last child.
	SignEnveloped(el *etree.Element) (*etree.Element, error)
	// SignString returns the signature of content.
	SignString(content string) ([]byte, error)
	GetSignatureMethodIdentifier() string
}

// mldsaSigningContext is a SigningContext for an ML-DSA key.
type mldsaSigningContext struct {
	signer crypto.Signer
	method string
	// template makes signatures that have everything but the right
	// SignatureMethod and SignatureValue.
	template *dsig.SigningContext
}

// placeholderSigner stands in for the ML-DSA key in goxmldsig.
type placeholderSigner struct{}

func (placeholderSigner) Public() crypto.PublicKey {
	return &ecdsa.PublicKey{Curve: elliptic.P256()}
}

func (placeholderSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return []byte("placeholder"), nil
}

func newMLDSASigningContext(signer crypto.Signer, certs [][]byte, method string) (SigningContext, error) {
	if got := MLDSAMethod(signer.Public()); got != method {
		if got == "" {
			return nil, fmt.Errorf("signature method %s requires an ML-DSA key and Go 1.27 or later, got %T", method, signer.Public())
		}
		return nil, fmt.Errorf("signature method %s cannot be used with a key for %s", method, got)
	}
	template, err := dsig.NewSigningContext(placeholderSigner{}, certs)
	if err != nil {
		return nil, err
	}
	template.Hash = mldsaDigests[method]
	template.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	return &mldsaSigningContext{signer, method, template}, nil
}

func (c *mldsaSigningContext) GetSignatureMethodIdentifier() string { return c.method }

func (c *mldsaSigningContext) SignString(content string) ([]byte, error) {
	// Options with no hash ask for pure ML-DSA, with an empty context.
	return c.signer.Sign(rand.Reader, []byte(content), crypto.Hash(0))
}

func (c *mldsaSigningContext) ConstructSignature(el *etree.Element, enveloped bool) (*etree.Element, error) {
	sigEl, err := c.template.ConstructSignature(el, enveloped)
	if err != nil {
		return nil, err
	}
	sigEl.FindElement("./SignedInfo/SignatureMethod").CreateAttr("Algorithm", c.method)

	// The namespaces in scope where the signature will be, as goxmldsig
	// collects them.
	ctx, err := etreeutils.NSBuildParentContext(el)
	if err != nil {
		return nil, err
	}
	if ctx, err = ctx.SubContext(el); err != nil {
		return nil, err
	}
	canonical, err := canonicalSignedInfo(ctx, sigEl)
	if err != nil {
		return nil, err
	}
	sig, err := c.SignString(string(canonical))
	if err != nil {
		return nil, err
	}
	sigEl.FindElement("./SignatureValue").SetText(base64.StdEncoding.EncodeToString(sig))
	return sigEl, nil
}

func (c *mldsaSigningContext) SignEnveloped(el *etree.Element) (*etree.Element, error) {
	sigEl, err := c.ConstructSignature(el, true)
	if err != nil {
		return nil, err
	}
	signed := el.Copy()
	signed.AddChild(sigEl)
	return signed, nil
}

// canonicalSignedInfo returns the canonical form of the ds:SignedInfo of
// sigEl, a ds:Signature with one, where ctx has the namespaces in scope
// around sigEl.
func canonicalSignedInfo(ctx etreeutils.NSContext, sigEl *etree.Element) ([]byte, error) {
	ctx, err := ctx.SubContext(sigEl)
	if err != nil {
		return nil, err
	}
	signedInfo, err := etreeutils.NSFindOneChildCtx(ctx, sigEl, dsig.Namespace, dsig.SignedInfoTag)
	if err != nil {
		return nil, err
	}
	if signedInfo == nil {
		return nil, errors.New("missing SignedInfo")
	}
	if signedInfo, err = etreeutils.NSDetatch(ctx, signedInfo); err != nil {
		return nil, err
	}
	methodEl := signedInfo.SelectElement(dsig.CanonicalizationMethodTag)
	if methodEl == nil {
		return nil, errors.New("missing CanonicalizationMethod")
	}
	var canonicalizer dsig.Canonicalizer
	switch method := methodEl.SelectAttrValue("Algorithm", ""); dsig.AlgorithmID(method) {
	case dsig.CanonicalXML10ExclusiveAlgorithmId:
		canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	case dsig.CanonicalXML10ExclusiveWithCommentsAlgorithmId:
		canonicalizer = dsig.MakeC14N10ExclusiveWithCommentsCanonicalizerWithPrefixList("")
	case dsig.CanonicalXML10RecAlgorithmId:
		canonicalizer = dsig.MakeC14N10RecCanonicalizer()
	case dsig.CanonicalXML10WithCommentsAlgorithmId:
		canonicalizer = dsig.MakeC14N10WithCommentsCanonicalizer()
	case dsig.CanonicalXML11AlgorithmId:
		canonicalizer = dsig.MakeC14N11Canonicalizer()
	case dsig.CanonicalXML11WithCommentsAlgorithmId:
		canonicalizer = dsig.MakeC14N11WithCommentsCanonicalizer()
	default:
		return nil, fmt.Errorf("invalid CanonicalizationMethod %q", method)
	}
	return canonicalizer.Canonicalize(signedInfo)
}

// Validate is ctx.Validate, except that it also verifies ML-DSA signatures,
// and ECDSA signatures in either encoding (see NormalizeSignature). el must
// declare all the namespaces it uses (see etreeutils.NSDetatch) and is not
// modified.
//
// Callers must refuse ML-DSA before they call it if it is not enabled.
func Validate(ctx *dsig.ValidationContext, el *etree.Element) (*etree.Element, error) {
	el = el.Copy()
	sigEl := mldsaSignature(el)
	if sigEl == nil {
		NormalizeSignature(el)
		return ctx.Validate(el)
	}
	cert, err := trustedCertificate(ctx, sigEl)
	if err != nil {
		return nil, err
	}
	scope, err := etreeutils.NewDefaultNSContext().SubContext(el)
	if err != nil {
		return nil, err
	}
	if err := verifyMLDSASignature(scope, sigEl, cert); err != nil {
		return nil, err
	}

	// The SignedInfo is authentic. What is left is to check that el is what
	// it references, which is where most attacks on XML signatures aim. To
	// leave that to goxmldsig, sign the same SignedInfo again, now with a
	// key made for the purpose and with ECDSA as its SignatureMethod, and
	// have goxmldsig trust only that key. It then accepts exactly this
	// SignedInfo, and nothing else that el may contain.
	return validateReference(ctx.IdAttribute, scope, el, sigEl)
}

// mldsaSignature returns the ds:Signature child of el if it uses ML-DSA. If
// el has several, it returns nil, and goxmldsig refuses the ones with
// ML-DSA.
func mldsaSignature(el *etree.Element) *etree.Element {
	var found *etree.Element
	for _, child := range el.ChildElements() {
		if child.Tag != dsig.SignatureTag || child.NamespaceURI() != dsig.Namespace {
			continue
		}
		if found != nil {
			return nil
		}
		found = child
	}
	if found == nil {
		return nil
	}
	methodEl := found.FindElement("./SignedInfo/SignatureMethod")
	if methodEl == nil || !IsMLDSAMethod(methodEl.SelectAttrValue("Algorithm", "")) {
		return nil
	}
	return found
}

var whitespace = regexp.MustCompile(`\s+`)

func decodeBase64(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(whitespace.ReplaceAllString(s, ""))
}

// trustedCertificate returns the certificate of ctx that sigEl says it is
// made with, as goxmldsig chooses it: the one in its KeyInfo or, if it has
// none, the only one in ctx.
func trustedCertificate(ctx *dsig.ValidationContext, sigEl *etree.Element) (*x509.Certificate, error) {
	roots, err := ctx.CertificateStore.Certificates()
	if err != nil {
		return nil, err
	}
	var cert *x509.Certificate
	if sigEl.SelectElement(dsig.KeyInfoTag) == nil {
		if len(roots) != 1 {
			return nil, errors.New("the signature does not say which certificate it is made with")
		}
		cert = roots[0]
	} else {
		certEl := sigEl.FindElement("./KeyInfo/X509Data/X509Certificate")
		if certEl == nil {
			return nil, errors.New("missing X509Certificate within KeyInfo")
		}
		raw, err := decodeBase64(certEl.Text())
		if err != nil {
			return nil, fmt.Errorf("cannot decode certificate: %w", err)
		}
		for _, root := range roots {
			if bytes.Equal(root.Raw, raw) {
				cert = root
			}
		}
		if cert == nil {
			return nil, errors.New("the signature is not made with a trusted certificate")
		}
	}
	if now := ctx.Clock.Now(); now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return nil, errors.New("the certificate is not valid at this time")
	}
	return cert, nil
}

// verifyMLDSASignature returns nil if the SignatureValue of sigEl is a
// signature of its SignedInfo by the key of cert.
func verifyMLDSASignature(scope etreeutils.NSContext, sigEl *etree.Element, cert *x509.Certificate) error {
	for _, tag := range []string{dsig.SignedInfoTag, dsig.SignatureValueTag} {
		if n := len(sigEl.SelectElements(tag)); n != 1 {
			return fmt.Errorf("the Signature has %d %s elements", n, tag)
		}
	}
	methods := sigEl.FindElements("./SignedInfo/SignatureMethod")
	if len(methods) != 1 {
		return fmt.Errorf("the SignedInfo has %d SignatureMethod elements", len(methods))
	}
	if err := checkSignatureContext(methods[0]); err != nil {
		return err
	}
	canonical, err := canonicalSignedInfo(scope, sigEl)
	if err != nil {
		return err
	}
	sig, err := decodeBase64(sigEl.SelectElement(dsig.SignatureValueTag).Text())
	if err != nil {
		return fmt.Errorf("cannot decode signature: %w", err)
	}
	return verifyMLDSA(cert.PublicKey, methods[0].SelectAttrValue("Algorithm", ""), canonical, sig)
}

// checkSignatureContext returns an error if methodEl, a SignatureMethod for
// ML-DSA, has a context string that is not empty, or other parameters. The
// draft leaves the string to the application, and forbids to just use the
// one in the signature where the application has one (§3.3.17). Ours is
// empty: a signature made for some other purpose is not one for SAML.
func checkSignatureContext(methodEl *etree.Element) error {
	children := methodEl.ChildElements()
	if len(children) == 0 {
		return nil
	}
	if len(children) > 1 || children[0].Tag != "SignatureContext" || children[0].NamespaceURI() != moreNamespace {
		return errors.New("the ML-DSA SignatureMethod has unknown parameters")
	}
	if strings.TrimSpace(children[0].Text()) != "" || len(children[0].ChildElements()) != 0 {
		return errors.New("the ML-DSA signature has a SignatureContext, which SAML does not use")
	}
	return nil
}

// validateReference has goxmldsig check that el is what the SignedInfo of
// sigEl, its Signature, references, and return what it covers. It changes
// sigEl.
func validateReference(idAttribute string, scope etreeutils.NSContext, el, sigEl *etree.Element) (*etree.Element, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	methodEl := sigEl.FindElement("./SignedInfo/SignatureMethod")
	methodEl.Child = nil
	methodEl.CreateAttr("Algorithm", dsig.ECDSASHA256SignatureMethod)
	for _, keyInfoEl := range sigEl.SelectElements(dsig.KeyInfoTag) {
		sigEl.RemoveChild(keyInfoEl)
	}
	canonical, err := canonicalSignedInfo(scope, sigEl)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(canonical)
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		return nil, err
	}
	sigEl.SelectElement(dsig.SignatureValueTag).SetText(base64.StdEncoding.EncodeToString(sig))

	cert := &x509.Certificate{PublicKeyAlgorithm: x509.ECDSA, PublicKey: key.Public()}
	ctx := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}})
	ctx.IdAttribute = idAttribute
	ctx.Clock = dsig.NewFakeClockAt(cert.NotBefore)
	return ctx.Validate(el)
}
