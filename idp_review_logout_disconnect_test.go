package saml

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// disconnectingClient stands for two things at once. It is the client of a
// request, which goes away while the IdP is still handling it: as soon as
// the IdP has looked one service provider up. And it is the
// ServiceProviderProvider that does those lookups, honouring the context of
// the request it is handed, the way one backed by a database would.
type disconnectingClient struct {
	ServiceProviderProvider
	ctx        context.Context
	disconnect context.CancelFunc
}

func (c *disconnectingClient) GetServiceProvider(r *http.Request, serviceProviderID string) (*EntityDescriptor, error) {
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	if c.disconnect != nil {
		defer c.disconnect()
	}
	return c.ServiceProviderProvider.GetServiceProvider(r, serviceProviderID)
}

// send returns r with a context that is cancelled when the client
// disconnects, which is what net/http does to the requests it serves.
func (c *disconnectingClient) send(r *http.Request) *http.Request {
	c.ctx, c.disconnect = context.WithCancel(r.Context())
	return r.WithContext(c.ctx)
}

// The participants of a session that can be reached over the SOAP binding
// are logged out even when the client of the logout is no longer there: a
// service provider that hangs up once its LogoutRequest is sent, or a
// browser that goes away in the middle of a logout.
func TestIDPLogoutSOAPParticipantsAfterDisconnect(t *testing.T) {
	loggedOutPage := func(t *testing.T, w *httptest.ResponseRecorder) {
		assert.Check(t, is.Equal(http.StatusOK, w.Code))
		assert.Check(t, is.Contains(w.Body.String(), "You have been logged out"))
		assert.Check(t, !strings.Contains(w.Body.String(), "could not be confirmed"), w.Body.String())
	}
	for _, tc := range []struct {
		name string
		// logout gives the session wiki and mail as participants, makes
		// client send the IdP the request that is to log them out, and
		// checks what the IdP answers.
		logout func(t *testing.T, st *soapLogoutTest, client *disconnectingClient, wiki, mail *ServiceProvider)
	}{
		{"SOAP LogoutRequest", func(t *testing.T, st *soapLogoutTest, client *disconnectingClient, wiki, mail *ServiceProvider) {
			st.login(t, st.initiator, wiki, mail)
			req := st.logoutRequest(t, st.initiator, nil)
			r := httptest.NewRequest(http.MethodPost, st.idp.LogoutURL.String(), bytes.NewReader(soapEnvelopeBytes(t, req)))
			r.Header.Set("Content-Type", "text/xml; charset=utf-8")
			r.Header.Set("SOAPAction", "http://www.oasis-open.org/committees/security")
			w := httptest.NewRecorder()
			st.idp.ServeSLO(w, client.send(r))

			checkStatus(t, soapLogoutResponse(t, st.initiator, w), StatusSuccess, "")
			assert.Check(t, st.sessions.ended)
		}},
		{"front-channel LogoutRequest", func(t *testing.T, st *soapLogoutTest, client *disconnectingClient, wiki, mail *ServiceProvider) {
			st.login(t, st.initiator, wiki, mail)
			req, err := st.initiator.MakeLogoutRequest(st.idp.LogoutURL.String(), "alice@example.com", WithSessionIndex("idp-session-index"))
			assert.NilError(t, err)
			u, err := st.initiator.RedirectLogoutRequestURL(req, "relay")
			assert.NilError(t, err)
			w := st.serveIDP(client.send(httptest.NewRequest(http.MethodGet, u.String(), nil)))

			resp, err := st.initiator.ParseLogoutResponse(next(t, w), []string{req.ID})
			assert.NilError(t, err)
			checkStatus(t, resp, StatusSuccess, "")
			assert.Check(t, st.sessions.ended)
		}},
		{"LogoutResponse", func(t *testing.T, st *soapLogoutTest, client *disconnectingClient, wiki, mail *ServiceProvider) {
			// A front-channel participant comes first, so the browser is
			// sent there, and it is on its way back with that
			// participant's LogoutResponse that the browser goes away.
			frontChannel := st.sps[0]
			st.login(t, frontChannel, wiki, mail)
			w := st.startLogout("")
			st.keepCookies(w)
			w = st.serveIDP(client.send(st.spAnswer(t, frontChannel, next(t, w))))

			loggedOutPage(t, w)
		}},
		{"StartLogout", func(t *testing.T, st *soapLogoutTest, client *disconnectingClient, wiki, mail *ServiceProvider) {
			st.login(t, wiki, mail)
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "https://idp.example.com/logout", nil)
			st.idp.StartLogout(w, client.send(r), st.sessions.session, "")

			loggedOutPage(t, w)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newSOAPLogoutTest(t)
			wiki, mail := st.addSOAPParticipant(t), st.addSOAPParticipant(t)
			client := &disconnectingClient{ServiceProviderProvider: st.idp.ServiceProviderProvider}
			st.idp.ServiceProviderProvider = client

			tc.logout(t, st, client, wiki.sp, mail.sp)

			assert.Assert(t, is.ErrorIs(client.ctx.Err(), context.Canceled), "the client has disconnected")
			for _, p := range []*soapParticipant{wiki, mail} {
				assert.Check(t, is.Len(p.requests(), 1), p.sp.MetadataURL.String())
				p.checkNoErrors(t)
			}
		})
	}
}
