package samlsp

import (
	"net/http"
	"testing"

	"github.com/beevik/etree"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/crewjam/saml"
)

// A SOAP LogoutRequest the IdP signed whose Version is not 2.0 is answered
// with a SOAP Fault, as any other request that is refused, and ends no
// session. The same request with Version 2.0 does.
func TestServeSLOSOAPLogoutRequestVersion(t *testing.T) {
	for _, version := range []string{"", "1.1", "2.1", "3.0"} {
		t.Run("Version "+version, func(t *testing.T) {
			app := newSOAPLogoutApp(t)
			alice := app.cookie(t, "alice@example.com", logoutTestNow, "index-1")

			req := app.soapLogoutRequest("index-1")
			req.Version = version
			status, body := app.post(t, "text/xml", app.idpSOAP(t, req))
			assert.Check(t, is.Equal(status, http.StatusInternalServerError))
			doc := etree.NewDocument()
			assert.NilError(t, doc.ReadFromBytes(body))
			assert.Check(t, doc.FindElement("/Envelope/Body/Fault") != nil, string(body))
			assert.Check(t, is.Equal(app.get(t, alice), http.StatusOK))
			assert.Assert(t, is.Len(app.errors, 1))

			req.Version = "2.0"
			status, body = app.post(t, "text/xml", app.idpSOAP(t, req))
			assert.Check(t, is.Equal(status, http.StatusOK))
			assert.Check(t, is.Equal(app.logoutResponseStatus(t, body), saml.StatusSuccess))
			assert.Check(t, app.get(t, alice) != http.StatusOK)
		})
	}
}
