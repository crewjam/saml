package samlsp

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/base64"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/crewjam/saml"
)

// A LogoutRequest goes where the IdP's metadata says, and that may be another
// IdP that trusts this service provider. Whatever NameQualifier the IdP put
// in its assertion, the request HandleStartLogout sends with the SOAP binding
// must say which IdP's user its NameID names, as the request it sends
// through the browser does.
func TestHandleStartLogoutSOAPNameQualifier(t *testing.T) {
	for _, tc := range []struct {
		name          string
		nameQualifier string
		wantSOAP      bool
	}{
		{name: "omitted", wantSOAP: true},
		{name: "the IdP", nameQualifier: logoutTestIDPEntityID, wantSOAP: true},
		{name: "another IdP", nameQualifier: "https://other-idp.example.com/metadata"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var errs []error
			lt, idp := newSOAPStartLogoutTest(t, &errs, saml.HTTPRedirectBinding)
			nameID := saml.NameID{
				Format:        string(saml.EmailAddressNameIDFormat),
				NameQualifier: tc.nameQualifier,
				Value:         "alice@example.com",
			}

			resp := lt.startLogout(context.Background(), lt.loginCookie(t, nameID))

			assertSessionDeleted(t, lt, resp)
			assert.Check(t, is.Equal(resp.Code, http.StatusFound))
			requests := idp.requests(t)
			if tc.wantSOAP {
				assert.Check(t, is.Len(errs, 0))
				assert.Check(t, is.Equal(resp.Header().Get("Location"), "/"))
				assert.Assert(t, is.Len(requests, 1))
				assert.Assert(t, requests[0].NameID != nil)
				want := nameID
				want.NameQualifier = logoutTestIDPEntityID
				assert.Check(t, is.DeepEqual(*requests[0].NameID, want))
				return
			}

			// No SOAP request is made. The browser is sent to the IdP
			// instead, with a request naming a user of this middleware's IdP.
			assert.Check(t, is.Len(requests, 0))
			assert.Assert(t, is.Len(errs, 1))
			assert.Check(t, is.ErrorIs(errs[0], errSOAPStartLogoutFailed))
			location := resp.Header().Get("Location")
			assert.Assert(t, strings.HasPrefix(location, logoutTestIDPRedirect+"?"), location)
			u, err := url.Parse(location)
			assert.NilError(t, err)
			deflated, err := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
			assert.NilError(t, err)
			buf, err := io.ReadAll(flate.NewReader(bytes.NewReader(deflated)))
			assert.NilError(t, err)
			var req saml.LogoutRequest
			assert.NilError(t, xml.Unmarshal(buf, &req))
			assert.Assert(t, req.NameID != nil)
			assert.Check(t, is.Equal(req.NameID.Value, nameID.Value))
			assert.Check(t, is.Equal(req.NameID.NameQualifier, logoutTestIDPEntityID))
		})
	}
}
