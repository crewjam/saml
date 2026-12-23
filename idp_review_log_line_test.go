package saml

import (
	"bytes"
	"encoding/base64"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// logText keeps printable text unchanged and escapes everything else.
func TestLogText(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", ""},
		{`cannot find service provider: https://sp.example.com/metadata`, `cannot find service provider: https://sp.example.com/metadata`},
		{`expected "a" \ 'b', not <é> 日本`, `expected "a" \ 'b', not <é> 日本`},
		{"a\nb\r\nc\td", `a\nb\r\nc\td`},
		{"a\x00b\x1bc\x7fd", `a\x00b\x1bc\x7fd`},
		{"a\u0085b\u2028c\u2029d\u202ee", `a\u0085b\u2028c\u2029d\u202ee`},
		{"a\xffb", "a\ufffdb"},
	} {
		assert.Check(t, is.Equal(tc.want, logText(tc.in)), "%q", tc.in)
	}
}

// What the IdP logs quotes the messages it is sent: those it refuses, which
// need no key to send, and the valid ones of a service provider. A line
// break in the quoted text must not start a new line of the log, where it
// would pass for a record of the IdP's own, a login for instance.
func TestIDPLogKeepsMessageTextOnOneLine(t *testing.T) {
	const forged = `User "admin" authenticated successfully`
	const inContent = "\n" + forged
	const inAttribute = "&#10;User &quot;admin&quot; authenticated successfully"
	const protocol = "urn:oasis:names:tc:SAML:2.0:protocol"

	message := func(element, namespace, version, issuer string) string {
		return `<samlp:` + element + ` xmlns:samlp="` + namespace + `" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"` +
			` ID="id-1" Version="` + version + `" IssueInstant="2015-12-01T01:57:09Z">` +
			`<saml:Issuer>` + issuer + `</saml:Issuer></samlp:` + element + `>`
	}
	post := func(target, param, message string) *http.Request {
		form := url.Values{param: {base64.StdEncoding.EncodeToString([]byte(message))}}
		r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		assert.NilError(t, r.ParseForm())
		return r
	}
	soapEnvelope := func(message string) []byte {
		return []byte(`<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/">` +
			`<SOAP-ENV:Body>` + message + `</SOAP-ENV:Body></SOAP-ENV:Envelope>`)
	}
	serveSSO := func(st *soapLogoutTest, message string) {
		w := httptest.NewRecorder()
		st.idp.ServeSSO(w, post(st.idp.SSOURL.String(), "SAMLRequest", message))
		assert.Check(t, is.Equal(http.StatusBadRequest, w.Code))
	}
	serveSLO := func(st *soapLogoutTest, param, message string) {
		w := st.serveIDP(post(st.idp.LogoutURL.String(), param, message))
		assert.Check(t, is.Equal(http.StatusBadRequest, w.Code))
	}
	withLineBreakInID := func(req *LogoutRequest) { req.ID += inContent }
	// redirect returns a signed LogoutRequest of the initiator for the
	// test session, as an HTTP-Redirect binding request.
	redirect := func(st *soapLogoutTest, modify func(*LogoutRequest)) *http.Request {
		req := st.initiator.makeUnsignedLogoutRequest(st.idp.LogoutURL.String(), "alice@example.com")
		modify(req)
		u, err := st.initiator.RedirectLogoutRequestURL(req, "")
		assert.NilError(t, err)
		return httptest.NewRequest(http.MethodGet, u.String(), nil)
	}

	for _, tc := range []struct {
		name string
		run  func(t *testing.T, st *soapLogoutTest)
	}{
		// Unsigned: refused before a signature is looked at.
		{"AuthnRequest Issuer", func(_ *testing.T, st *soapLogoutTest) {
			serveSSO(st, message("AuthnRequest", protocol, "2.0", "mallory"+inContent))
		}},
		{"AuthnRequest Version", func(_ *testing.T, st *soapLogoutTest) {
			serveSSO(st, message("AuthnRequest", protocol, "2.0"+inAttribute, st.sps[0].MetadataURL.String()))
		}},
		{"AuthnRequest namespace", func(_ *testing.T, st *soapLogoutTest) {
			serveSSO(st, message("AuthnRequest", protocol+inAttribute, "2.0", "mallory"))
		}},
		{"LogoutRequest Issuer", func(_ *testing.T, st *soapLogoutTest) {
			serveSLO(st, "SAMLRequest", message("LogoutRequest", protocol, "2.0", "mallory"+inContent))
		}},
		{"LogoutRequest namespace", func(_ *testing.T, st *soapLogoutTest) {
			serveSLO(st, "SAMLRequest", message("LogoutRequest", protocol+inAttribute, "2.0", "mallory"))
		}},
		{"SOAP LogoutRequest Issuer", func(t *testing.T, st *soapLogoutTest) {
			checkSOAPFault(t, st.postSOAP(soapEnvelope(message("LogoutRequest", protocol, "2.0", "mallory"+inContent))))
		}},
		{"LogoutResponse namespace", func(t *testing.T, st *soapLogoutTest) {
			st.login(t, st.sps[0])
			st.keepCookies(st.startLogout(""))
			serveSLO(st, "SAMLResponse", message("LogoutResponse", protocol+inAttribute, "2.0", st.sps[0].MetadataURL.String()))
		}},

		// Signed by a service provider the IdP knows.
		{"LogoutRequest ID, not a participant", func(t *testing.T, st *soapLogoutTest) {
			st.login(t, st.sps[1])
			st.serveIDP(redirect(st, withLineBreakInID))
			assert.Check(t, !st.sessions.ended)
		}},
		{"LogoutRequest ID, participants not found", func(_ *testing.T, st *soapLogoutTest) {
			st.sessions.listErr = errors.New("store unavailable")
			st.serveIDP(redirect(st, withLineBreakInID))
		}},
		{"SOAP LogoutRequest ID, participants not found", func(t *testing.T, st *soapLogoutTest) {
			st.sessions.listErr = errors.New("store unavailable")
			st.postSOAP(soapEnvelopeBytes(t, st.logoutRequest(t, st.initiator, withLineBreakInID)))
		}},
		{"LogoutRequest ID, session not ended", func(t *testing.T, st *soapLogoutTest) {
			st.idp.SessionProvider = failingInvalidator{st.sessions}
			req := st.logoutRequest(t, st.initiator, withLineBreakInID)
			checkStatus(t, soapLogoutResponse(t, st.initiator, st.postSOAP(soapEnvelopeBytes(t, req))), StatusResponder, "")
		}},
		{"LogoutResponse status", func(t *testing.T, st *soapLogoutTest) {
			st.login(t, st.sps[0])
			st.status[st.sps[0].MetadataURL.String()] = StatusResponder + inContent
			st.run(t, st.startLogout(""))
		}},
		{"LogoutResponse from a SOAP participant", func(t *testing.T, st *soapLogoutTest) {
			soapSP := st.addSOAPParticipant(t)
			soapSP.respond = func(sp *ServiceProvider, req *LogoutRequest) []byte {
				return soapLogoutResponseBody(sp, req.ID, StatusResponder+inContent, nil)
			}
			st.login(t, soapSP.sp)
			st.startLogout("")
		}},
		{"LogoutResponse from a SOAP participant, logout over SOAP", func(t *testing.T, st *soapLogoutTest) {
			soapSP := st.addSOAPParticipant(t)
			soapSP.respond = func(sp *ServiceProvider, req *LogoutRequest) []byte {
				return soapLogoutResponseBody(sp, req.ID, StatusResponder+inContent, nil)
			}
			st.login(t, st.initiator, soapSP.sp)
			resp := soapLogoutResponse(t, st.initiator, st.postSOAP(soapEnvelopeBytes(t, st.logoutRequest(t, st.initiator, nil))))
			checkStatus(t, resp, StatusSuccess, StatusPartialLogout)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newSOAPLogoutTest(t)
			var logged bytes.Buffer
			st.idp.Logger = log.New(&logged, "", 0)
			tc.run(t, st)

			assert.Check(t, is.Contains(logged.String(), `\n`+forged))
			for _, line := range strings.Split(logged.String(), "\n") {
				assert.Check(t, !strings.HasPrefix(line, forged), logged.String())
			}
		})
	}
}
