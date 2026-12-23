package samlsp

import (
	"bytes"
	"net/http"
	"net/url"
	"slices"

	"github.com/crewjam/saml"
)

// Message is a SAML protocol message that is ready to send to the identity
// provider through the user's browser. Depending on Binding, it is either a
// redirect or an HTML form that submits itself.
type Message struct {
	// ID is the ID of the message. For an AuthnRequest, pass it to
	// ParseResponse with WithRequestID.
	ID string

	// Binding is the SAML binding that carries the message:
	// saml.HTTPRedirectBinding, saml.HTTPPostBinding,
	// saml.HTTPPostSimpleSignBinding, that of a custom Binding, or
	// saml.SOAPBinding for an answer to the IdP made with NewMessage.
	Binding string

	// Destination is the IdP endpoint the message is sent to.
	Destination string

	// RelayState is the RelayState that goes with the message.
	RelayState string

	authnContext *saml.RequestedAuthnContext // of an AuthnRequest
	idp          string                      // the entity ID of the IdP an AuthnRequest is sent to

	redirectURL *url.URL
	formFields  url.Values
	form        []byte
	scriptHash  string
	write       func(http.ResponseWriter)
}

// RequestedAuthnContext returns the authentication context that an
// AuthnRequest asked for with WithAuthnContext, or nil if it asked for
// none or the message is not an AuthnRequest. Keep it with Message.ID and
// pass both to ParseResponse with WithRequest, which then enforces it
// (x/samlsp/pending does this for you).
func (m *Message) RequestedAuthnContext() *saml.RequestedAuthnContext {
	return cloneRequestedAuthnContext(m.authnContext)
}

// IdentityProvider returns the entity ID of the identity provider that an
// AuthnRequest made by Config.AuthnRequest is sent to: that of the
// metadata the call used, whether named with WithIdentityProvider,
// IdentityProviderContext or the MetadataFunc passed to New. It is never ""
// for such a request, because AuthnRequest refuses metadata that has no
// entityID; for any other message it is "".
//
// Only that IdP should answer the request. Keep it with Message.ID and
// pass it to ParseResponse with WithExpectedIssuer, which then refuses a
// Response from any other IdP (x/samlsp/pending does this for you). This
// matters to an SP that trusts several IdPs: a Response is verified
// against the IdP that ParseResponse is given, and the request ID alone
// does not say which one that must be.
func (m *Message) IdentityProvider() string { return m.idp }

// cloneRequestedAuthnContext returns a copy of rac that shares nothing
// with it, or nil.
func cloneRequestedAuthnContext(rac *saml.RequestedAuthnContext) *saml.RequestedAuthnContext {
	if rac == nil {
		return nil
	}
	c := *rac
	c.AuthnContextClassRefs = slices.Clone(rac.AuthnContextClassRefs)
	return &c
}

// RedirectURL returns the URL to redirect the browser to, for a message
// with the HTTP-Redirect binding. For any other binding it returns nil.
func (m *Message) RedirectURL() *url.URL {
	if m.redirectURL == nil {
		return nil
	}
	u := *m.redirectURL
	return &u
}

// FormFields returns the fields that a message with a POST binding
// (saml.HTTPPostBinding or saml.HTTPPostSimpleSignBinding) posts to
// Destination, RelayState included, for an application that builds the
// form itself: for example, one that hands the message to an API client
// rather than writing HTML. For any other message it returns nil.
//
// An application that builds the form must escape the fields, and should
// keep what Write's page does: submit the form at once, and not cache it.
func (m *Message) FormFields() url.Values {
	if m.formFields == nil {
		return nil
	}
	return cloneValues(m.formFields)
}

// Write sends the message to the browser. With the HTTP-Redirect binding,
// it writes a 302 redirect. With the POST bindings, it writes an HTML page
// with a form that submits itself, and a Content-Security-Policy that allows
// only the form's script. A Message made with NewMessage writes what its
// function writes. Write must be called before anything else is written
// to w.
func (m *Message) Write(w http.ResponseWriter) {
	if m.write != nil {
		m.write(w)
		return
	}
	h := w.Header()
	// saml-bindings-2.0-os §3.4.5.1 and §3.5.5.1.
	h.Set("Cache-Control", "no-cache, no-store")
	h.Set("Pragma", "no-cache")

	if m.redirectURL != nil {
		h.Set("Location", m.redirectURL.String())
		w.WriteHeader(http.StatusFound)
		return
	}

	h.Set("Content-Security-Policy", "default-src; script-src '"+m.scriptHash+"'; referrer no-referrer;")
	h.Set("Content-Type", "text/html; charset=utf-8")
	var buf bytes.Buffer
	buf.WriteString(`<!DOCTYPE html><html xmlns="http://www.w3.org/1999/xhtml">` +
		`<head><title>Continue</title></head><body>`)
	buf.Write(m.form)
	buf.WriteString(`</body></html>`)
	_, _ = w.Write(buf.Bytes()) //nolint:gosec // the form is built by package saml, which escapes its values
}

// ServeHTTP calls Write, so that a Message can be returned as an
// http.Handler.
func (m *Message) ServeHTTP(w http.ResponseWriter, _ *http.Request) { m.Write(w) }
