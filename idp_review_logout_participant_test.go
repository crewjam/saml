package saml

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// A service provider that the session was never used for cannot end it,
// or have the logout propagated to the SPs it was used for, by naming the
// user's NameID. The answer it gets is that for a user with no session.
func TestSPInitiatedLogoutRefusesNonParticipant(t *testing.T) {
	pt := newPropagationTest(t)
	pt.login(t, pt.sps[1], pt.sps[2])

	outsider := pt.sps[0]
	logoutRequest, err := outsider.MakeLogoutRequest(pt.idp.LogoutURL.String(), "alice@example.com")
	assert.NilError(t, err)
	u, err := outsider.RedirectLogoutRequestURL(logoutRequest, "")
	assert.NilError(t, err)

	w := pt.serveIDP(httptest.NewRequest(http.MethodGet, u.String(), nil))
	assert.Check(t, !pt.sessions.ended)
	assert.Check(t, is.Len(pt.received[pt.sps[1].MetadataURL.String()], 0))
	assert.Check(t, is.Len(pt.received[pt.sps[2].MetadataURL.String()], 0))

	resp := decodeLogoutResponse(t, w)
	assert.Check(t, is.Equal(StatusSuccess, resp.Status.StatusCode.Value))
	assert.Check(t, is.Equal(logoutRequest.ID, resp.InResponseTo))
}

// Without participants recorded for the session, nothing is known, and the
// request is honoured as before.
func TestSPInitiatedLogoutWithoutRecordedParticipants(t *testing.T) {
	pt := newPropagationTest(t)
	sp := pt.sps[0]
	logoutRequest, err := sp.MakeLogoutRequest(pt.idp.LogoutURL.String(), "alice@example.com")
	assert.NilError(t, err)
	u, err := sp.RedirectLogoutRequestURL(logoutRequest, "")
	assert.NilError(t, err)

	w := pt.serveIDP(httptest.NewRequest(http.MethodGet, u.String(), nil))
	assert.Check(t, pt.sessions.ended)
	_, err = sp.ParseLogoutResponse(next(t, w), []string{logoutRequest.ID})
	assert.NilError(t, err)
}

// The same holds for a LogoutRequest sent over SOAP, where no browser, and
// so no session cookie, shows that the user is involved.
func TestIDPServeSLOOverSOAPRefusesNonParticipant(t *testing.T) {
	st := newSOAPLogoutTest(t)
	soapSP := st.addSOAPParticipant(t)
	st.login(t, soapSP.sp)

	resp := soapLogoutResponse(t, st.initiator, st.postSOAP(soapEnvelopeBytes(t, st.logoutRequest(t, st.initiator, nil))))
	checkStatus(t, resp, StatusSuccess, "")
	assert.Check(t, !st.sessions.ended)
	assert.Check(t, is.Len(soapSP.requests(), 0))
}

// A service provider that is not a participant of a user's sessions gets
// the answer it would get for a user who has no session at all. If the two
// differed, every registered service provider could ask the IdP who is
// logged in.
func TestLogoutAnswerDoesNotTellNonParticipantWhoIsLoggedIn(t *testing.T) {
	for _, tc := range []struct {
		name  string
		probe func(t *testing.T, st *soapLogoutTest, nameID string) *LogoutResponse
	}{
		{"HTTP-Redirect", func(t *testing.T, st *soapLogoutTest, nameID string) *LogoutResponse {
			u, err := st.initiator.MakeRedirectLogoutRequest(nameID, "")
			assert.NilError(t, err)
			return decodeLogoutResponse(t, st.serveIDP(httptest.NewRequest(http.MethodGet, u.String(), nil)))
		}},
		{"SOAP", func(t *testing.T, st *soapLogoutTest, nameID string) *LogoutResponse {
			req := st.logoutRequest(t, st.initiator, func(req *LogoutRequest) {
				req.NameID.Value = nameID
				req.setSessionIndexes(nil)
			})
			return soapLogoutResponse(t, st.initiator, st.postSOAP(soapEnvelopeBytes(t, req)))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newSOAPLogoutTest(t)
			st.login(t, st.sps[1]) // alice, at a service provider other than the one asking

			loggedIn := tc.probe(t, st, "alice@example.com")
			noSession := tc.probe(t, st, "bob@example.com")
			assert.Check(t, is.DeepEqual(noSession.Status, loggedIn.Status))
			assert.Check(t, !st.sessions.ended)
		})
	}
}
