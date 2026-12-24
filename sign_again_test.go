package saml

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/xml"
	"testing"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// signAgainMessage is a message the SP signs, for the tests of signing it
// more than once.
type signAgainMessage struct {
	sign      func(sp *ServiceProvider) error
	element   func() *etree.Element
	signature func() *etree.Element
	change    func()       // changes a signed field
	reread    func() error // replaces the message with itself, serialized and parsed
}

func signAgainMessages(e *spcovEnv) map[string]signAgainMessage {
	reread := func(el *etree.Element, v any) error {
		doc := etree.NewDocument()
		doc.SetRoot(el)
		buf, err := doc.WriteToBytes()
		if err != nil {
			return err
		}
		return xml.Unmarshal(buf, v)
	}
	issuer := &Issuer{Value: e.sp.MetadataURL.String()}

	authn := &AuthnRequest{ID: "id-authn", Version: "2.0", IssueInstant: spcovNow, Issuer: issuer, Destination: "https://idp.example.com/1"}
	logout := e.logoutRequest()
	logout.Issuer = issuer
	response := e.logoutResponse()
	response.Issuer = issuer
	return map[string]signAgainMessage{
		"AuthnRequest": {
			sign:      func(sp *ServiceProvider) error { return sp.SignAuthnRequest(authn) },
			element:   func() *etree.Element { return authn.Element() },
			signature: func() *etree.Element { return authn.Signature },
			change:    func() { authn.Destination = "https://idp.example.com/2" },
			reread: func() error {
				el := authn.Element()
				*authn = AuthnRequest{}
				return reread(el, authn)
			},
		},
		"LogoutRequest": {
			sign:      func(sp *ServiceProvider) error { return sp.SignLogoutRequest(logout) },
			element:   func() *etree.Element { return logout.Element() },
			signature: func() *etree.Element { return logout.Signature },
			change:    func() { logout.Destination = "https://idp.example.com/2" },
			reread: func() error {
				el := logout.Element()
				*logout = LogoutRequest{}
				return reread(el, logout)
			},
		},
		"LogoutResponse": {
			sign:      func(sp *ServiceProvider) error { return sp.SignLogoutResponse(response) },
			element:   func() *etree.Element { return response.Element() },
			signature: func() *etree.Element { return response.Signature },
			change:    func() { response.Destination = "https://idp.example.com/2" },
			reread: func() error {
				el := response.Element()
				*response = LogoutResponse{}
				return reread(el, response)
			},
		},
	}
}

// verify checks el, once serialized and parsed, as the IdP checks the
// messages it receives.
func (m signAgainMessage) verify(t *testing.T, cert *x509.Certificate, el *etree.Element) error {
	t.Helper()
	root := spcovParse(t, string(spcovSerialize(t, el)))
	_, err := verifiedEnvelopedElement(root, []*x509.Certificate{cert}, dsig.NewFakeClockAt(spcovNow))
	return err
}

// checkSigned checks that the message has one Signature, after its Issuer
// (saml-core §3.2.1, §3.2.2), and that it is valid.
func (m signAgainMessage) checkSigned(t *testing.T, cert *x509.Certificate) {
	t.Helper()
	el := m.element()
	assert.Check(t, is.Len(el.FindElements(".//Signature"), 1))
	assert.Check(t, is.Equal(el.ChildElements()[0].Tag, "Issuer"))
	assert.Check(t, is.Equal(el.ChildElements()[1].Tag, "Signature"))
	assert.Check(t, m.verify(t, cert, el))
}

func signAgainSetup(t *testing.T) *spcovEnv {
	e := spcovSetup(t)
	e.sp.SignatureMethod = dsig.RSASHA256SignatureMethod
	return e
}

// Signing a message again replaces its signature with one that is valid,
// whether or not the message has changed or was read from XML.
func TestSignMessageAgain(t *testing.T) {
	e := signAgainSetup(t)
	for name, m := range signAgainMessages(e) {
		t.Run(name, func(t *testing.T) {
			assert.NilError(t, m.sign(e.sp))
			m.checkSigned(t, e.sp.Certificate)
			first := spcovSerialize(t, m.signature().Copy())

			// RSA PKCS #1 v1.5 signatures are deterministic: the same
			// message gets the same signature, however often it is signed.
			for range 2 {
				assert.NilError(t, m.sign(e.sp))
				m.checkSigned(t, e.sp.Certificate)
				assert.Check(t, is.Equal(string(spcovSerialize(t, m.signature().Copy())), string(first)))
			}

			m.change()
			assert.Check(t, m.verify(t, e.sp.Certificate, m.element()) != nil, "the old signature covers the change")
			assert.NilError(t, m.sign(e.sp))
			m.checkSigned(t, e.sp.Certificate)
			assert.Check(t, string(spcovSerialize(t, m.signature().Copy())) != string(first))

			assert.NilError(t, m.reread())
			assert.Assert(t, m.signature() != nil)
			assert.NilError(t, m.sign(e.sp))
			m.checkSigned(t, e.sp.Certificate)
		})
	}
}

// Signing again with another key leaves nothing of the first signature.
func TestSignMessageAgainWithAnotherKey(t *testing.T) {
	e := signAgainSetup(t)
	other := *e.sp
	other.Key, other.Certificate = aqKeyPair(t)
	other.SignatureMethod = dsig.RSASHA512SignatureMethod
	for name, m := range signAgainMessages(e) {
		t.Run(name, func(t *testing.T) {
			assert.NilError(t, m.sign(e.sp))
			assert.NilError(t, m.sign(&other))
			m.checkSigned(t, other.Certificate)
			assert.Check(t, m.verify(t, e.sp.Certificate, m.element()) != nil)
			method := m.signature().FindElement("./SignedInfo/SignatureMethod")
			assert.Assert(t, method != nil)
			assert.Check(t, is.Equal(method.SelectAttrValue("Algorithm", ""), dsig.RSASHA512SignatureMethod))
		})
	}
}

// When a message cannot be signed again it keeps the signature it has,
// which is still valid.
func TestSignMessageAgainFails(t *testing.T) {
	e := signAgainSetup(t)
	bogus := *e.sp
	bogus.SignatureMethod = "bogus"
	noKey := *e.sp
	noKey.Key = nil
	broken := *e.sp
	broken.Key = spcovBrokenKey(e.sp.Key.(*rsa.PrivateKey))
	for name, m := range signAgainMessages(e) {
		t.Run(name, func(t *testing.T) {
			assert.NilError(t, m.sign(e.sp))
			before := m.signature()
			for reason, sp := range map[string]*ServiceProvider{"method": &bogus, "no key": &noKey, "broken key": &broken} {
				assert.Check(t, m.sign(sp) != nil, reason)
				assert.Check(t, m.signature() == before, reason)
				m.checkSigned(t, e.sp.Certificate)
			}
		})
	}
}

// A message that carries a second signature is refused, so a signature that
// is not replaced cannot go unnoticed.
func TestSignMessageTwoSignaturesRefused(t *testing.T) {
	e := signAgainSetup(t)
	for name, m := range signAgainMessages(e) {
		t.Run(name, func(t *testing.T) {
			assert.NilError(t, m.sign(e.sp))
			el := m.element()
			el.AddChild(m.signature().Copy())
			assert.Check(t, m.verify(t, e.sp.Certificate, el) != nil)
		})
	}
}
