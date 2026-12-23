package samlidp

import (
	"bytes"
	"encoding/base64"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// A username with a newline cannot forge a log line.
func TestLoginLogsUsernameQuoted(t *testing.T) {
	s := covNewServer(t, &MemoryStore{})
	var logged bytes.Buffer
	s.logger = log.New(&logged, "", 0)

	form := url.Values{"user": {"mallory\nUser 'admin' authenticated successfully"}, "password": {"x"}}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, covLoginRequest(form.Encode()))
	assert.Check(t, is.Equal(http.StatusOK, w.Code))

	lines := strings.Split(strings.TrimSpace(logged.String()), "\n")
	assert.Check(t, is.Len(lines, 1), logged.String())
	assert.Check(t, is.Contains(lines[0], `"mallory\nUser 'admin' authenticated successfully"`))
}

// A request the IdP refuses cannot forge a log line either, any more than a
// username can (TestLoginLogsUsernameQuoted).
func TestRefusedRequestLogsOneLine(t *testing.T) {
	s := covNewServer(t, &MemoryStore{})
	var logged bytes.Buffer
	s.IDP.Logger = log.New(&logged, "", 0)

	const line = "\nUser \"admin\" authenticated successfully"
	const attrLine = "&#10;User &quot;admin&quot; authenticated successfully"
	const protocol = "urn:oasis:names:tc:SAML:2.0:protocol"
	for _, tc := range []struct{ path, element, namespace, version, issuer string }{
		{"/sso", "AuthnRequest", protocol, "2.0", "mallory" + line},
		{"/sso", "AuthnRequest", protocol, "2.0" + attrLine, "mallory"},
		{"/sso", "AuthnRequest", protocol + attrLine, "2.0", "mallory"},
		{"/slo", "LogoutRequest", protocol, "2.0", "mallory" + line},
		{"/slo", "LogoutRequest", protocol + attrLine, "2.0", "mallory"},
	} {
		logged.Reset()
		request := `<samlp:` + tc.element + ` xmlns:samlp="` + tc.namespace + `" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"` +
			` ID="id-1" Version="` + tc.version + `" IssueInstant="2015-12-01T01:57:09Z">` +
			`<saml:Issuer>` + tc.issuer + `</saml:Issuer></samlp:` + tc.element + `>`
		form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte(request))}}
		r := httptest.NewRequest("POST", "https://idp.example.com"+tc.path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		assert.Check(t, is.Equal(http.StatusBadRequest, w.Code))

		lines := strings.Split(strings.TrimSpace(logged.String()), "\n")
		assert.Check(t, is.Len(lines, 1), logged.String())
		assert.Check(t, is.Contains(lines[0], `\nUser "admin" authenticated successfully`))
	}
}
