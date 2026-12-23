package saml

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/crewjam/saml/logger"
)

// captureDefaultLogger sends what logger.DefaultLogger logs during the test
// to the returned buffer.
func captureDefaultLogger(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	previous := logger.DefaultLogger.Writer()
	logger.DefaultLogger.SetOutput(&buf)
	t.Cleanup(func() { logger.DefaultLogger.SetOutput(previous) })
	return &buf
}

// An IdentityProvider whose Logger is not set refuses a request it cannot
// accept as one with a Logger does, and logs the reason to
// logger.DefaultLogger, instead of panicking.
func TestIDPWithoutLoggerRejectsInvalidRequests(t *testing.T) {
	form := func(values url.Values) func() *http.Request {
		return func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "https://idp.example.com/", strings.NewReader(values.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			return r
		}
	}
	get := func(query string) func() *http.Request {
		return func() *http.Request {
			return httptest.NewRequest(http.MethodGet, "https://idp.example.com/"+query, nil)
		}
	}
	soap := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "https://idp.example.com/", strings.NewReader("not a SOAP envelope"))
		r.Header.Set("Content-Type", "text/xml; charset=utf-8")
		r.Header.Set("SOAPAction", "http://www.oasis-open.org/committees/security")
		return r
	}

	for _, tc := range []struct {
		name       string
		path       string
		request    func() *http.Request
		wantStatus int
	}{
		{"SSO without SAMLRequest", "/saml/sso", get(""), http.StatusBadRequest},
		{"SSO with unreadable SAMLRequest in redirect", "/saml/sso", get("?SAMLRequest=junk"), http.StatusBadRequest},
		{"SSO with unreadable SAMLRequest in post", "/saml/sso", form(url.Values{"SAMLRequest": {"junk"}}), http.StatusBadRequest},
		{"SLO without SAMLRequest", "/saml/slo", get(""), http.StatusBadRequest},
		{"SLO with unreadable SAMLRequest in redirect", "/saml/slo", get("?SAMLRequest=junk"), http.StatusBadRequest},
		{"SLO with unreadable SAMLRequest in post", "/saml/slo", form(url.Values{"SAMLRequest": {"junk"}}), http.StatusBadRequest},
		{"SLO with unreadable SAMLResponse", "/saml/slo", get("?SAMLResponse=junk"), http.StatusBadRequest},
		// SOAP 1.1 §6.2: a fault is sent with HTTP 500.
		{"SLO with unreadable SOAP message", "/saml/slo", soap, http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			test := newSLOTest(t)
			test.IDP.LogoutBindings = append(test.IDP.LogoutBindings, SOAPBinding)
			test.IDP.Logger = nil
			logged := captureDefaultLogger(t)

			r := tc.request()
			r.URL.Path = tc.path
			w := httptest.NewRecorder()
			test.IDP.Handler().ServeHTTP(w, r)

			assert.Check(t, is.Equal(tc.wantStatus, w.Code))
			assert.Check(t, logged.Len() > 0, "the reason is logged to logger.DefaultLogger")
		})
	}
}

// A participant that cannot be logged out must not keep an IdentityProvider
// without a Logger from logging out the ones that can.
func TestIDPWithoutLoggerPropagatesLogout(t *testing.T) {
	t.Run("LogoutRequest over SOAP", func(t *testing.T) {
		st := newSOAPLogoutTest(t)
		st.idp.Logger = nil
		logged := captureDefaultLogger(t)
		soapSP := st.addSOAPParticipant(t)
		frontChannel := st.sps[1]
		st.login(t, st.initiator, frontChannel, soapSP.sp)

		w := st.postSOAP(soapEnvelopeBytes(t, st.logoutRequest(t, st.initiator, nil)))
		resp := soapLogoutResponse(t, st.initiator, w)
		checkStatus(t, resp, StatusSuccess, StatusPartialLogout)
		assert.Check(t, st.sessions.ended)
		assert.Check(t, is.Len(soapSP.requests(), 1), "the SOAP participant is still logged out")
		assert.Check(t, is.Contains(logged.String(), frontChannel.MetadataURL.String()))
	})
	t.Run("StartLogout", func(t *testing.T) {
		pt := newPropagationTest(t)
		pt.idp.Logger = nil
		logged := captureDefaultLogger(t)
		noSLO, reachable := pt.sps[0], pt.sps[1]
		pt.login(t, noSLO, reachable)
		noSLO.SloURL = url.URL{}

		w := pt.startLogout(propagationReturnURL)
		assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Check(t, is.Contains(w.Body.String(), reachable.SloURL.String()), "the next participant is sent a LogoutRequest")
		assert.Check(t, is.Contains(logged.String(), noSLO.MetadataURL.String()))
	})
}
