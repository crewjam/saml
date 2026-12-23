package saml

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// baseIDSessionProvider wraps a trackingSessionProvider with the kind of
// InvalidateSession that AcceptLogoutRequestBaseID expects an application
// to write: it reads the BaseID itself, and takes the employee number of
// baseIDElement for the user of the session.
type baseIDSessionProvider struct{ *trackingSessionProvider }

func (p baseIDSessionProvider) InvalidateSession(w http.ResponseWriter, r *http.Request, req *IdpLogoutRequest) error {
	if req.Request.BaseID == nil {
		return p.trackingSessionProvider.InvalidateSession(w, r, req)
	}
	if number := req.Request.BaseID.FindElement("./Number"); number != nil && number.Text() == "42" {
		p.ended = true
	}
	return nil
}

// A LogoutRequest that names the principal by BaseID matches no session, so
// a SessionParticipantTracker has no participants to report for it. An IdP
// that took the empty list to mean "nothing is known" would let any
// registered service provider end the session, tell none of the others, and
// answer Success. The request has to be refused instead, whoever sends it.
func TestSPInitiatedLogoutByBaseIDWithTracker(t *testing.T) {
	for _, tc := range []struct {
		name        string
		binding     string
		encrypted   bool
		participant bool
	}{
		{"HTTP-Redirect, BaseID, sender is not a participant", HTTPRedirectBinding, false, false},
		{"HTTP-Redirect, BaseID, sender is a participant", HTTPRedirectBinding, false, true},
		{"HTTP-Redirect, BaseID in an EncryptedID, sender is not a participant", HTTPRedirectBinding, true, false},
		{"HTTP-Redirect, BaseID in an EncryptedID, sender is a participant", HTTPRedirectBinding, true, true},
		{"SOAP, BaseID, sender is not a participant", SOAPBinding, false, false},
		{"SOAP, BaseID, sender is a participant", SOAPBinding, false, true},
		{"SOAP, BaseID in an EncryptedID, sender is not a participant", SOAPBinding, true, false},
		{"SOAP, BaseID in an EncryptedID, sender is a participant", SOAPBinding, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newSOAPLogoutTest(t)
			st.idp.AcceptLogoutRequestBaseID = true
			st.idp.SessionProvider = baseIDSessionProvider{st.sessions}
			sp, others := st.sps[0], st.sps[1:]
			st.login(t, others...)
			if tc.participant {
				st.login(t, sp)
			}

			req := sp.makeUnsignedLogoutRequest(st.idp.LogoutURL.String(), "alice@example.com")
			req.NameID = nil
			if tc.encrypted {
				req.EncryptedID = encryptedNameID(t, baseIDElement(), st.idp.Certificate)
			} else {
				req.BaseID = baseIDElement()
			}

			var resp *LogoutResponse
			if tc.binding == SOAPBinding {
				assert.NilError(t, sp.SignLogoutRequest(req))
				resp = soapLogoutResponse(t, sp, st.postSOAP(soapEnvelopeBytes(t, req)))
			} else {
				u, err := sp.RedirectLogoutRequestURL(req, "")
				assert.NilError(t, err)
				resp = decodeLogoutResponse(t, st.serveIDP(httptest.NewRequest(http.MethodGet, u.String(), nil)))
			}

			checkStatus(t, resp, StatusResponder, "")
			assert.Check(t, is.Equal(req.ID, resp.InResponseTo))
			assert.Check(t, !st.sessions.ended)
			for _, other := range others {
				assert.Check(t, is.Len(st.received[other.MetadataURL.String()], 0))
			}
		})
	}
}

// Accepting BaseIDs must not get in the way of a logout by NameID: from a
// participant it still ends the session and reaches every other participant.
func TestSPInitiatedLogoutByNameIDWithBaseIDAccepted(t *testing.T) {
	pt := newPropagationTest(t)
	pt.idp.AcceptLogoutRequestBaseID = true
	pt.idp.SessionProvider = baseIDSessionProvider{pt.sessions}
	sp, others := pt.sps[0], pt.sps[1:]
	pt.login(t, pt.sps...)

	req, err := sp.MakeLogoutRequest(pt.idp.LogoutURL.String(), "alice@example.com")
	assert.NilError(t, err)
	u, err := sp.RedirectLogoutRequestURL(req, "")
	assert.NilError(t, err)

	w := pt.run(t, pt.serveIDP(httptest.NewRequest(http.MethodGet, u.String(), nil)))
	checkStatus(t, decodeLogoutResponse(t, w), StatusSuccess, "")
	assert.Check(t, pt.sessions.ended)
	for _, other := range others {
		assert.Check(t, is.Len(pt.received[other.MetadataURL.String()], 1))
	}
}
