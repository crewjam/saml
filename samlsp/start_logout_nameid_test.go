package samlsp

import (
	"context"
	"encoding/base64"
	"encoding/xml"
	"net/http"
	"net/url"
	"regexp"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/testsaml"
)

// The LogoutRequest sent through the browser names the user with the Format
// and SPNameQualifier that the IDP gave the NameID, not with those the service
// provider is configured to ask for (saml-profiles §4.4.4.1).
func TestHandleStartLogoutFrontChannelNameID(t *testing.T) {
	want := soapStartLogoutNameID
	check := func(t *testing.T, lt *logoutTest, got *saml.NameID) {
		t.Helper()
		assert.Assert(t, got != nil)
		assert.Check(t, is.Equal(want.Value, got.Value))
		assert.Check(t, is.Equal(want.Format, got.Format))
		assert.Check(t, is.Equal(want.SPNameQualifier, got.SPNameQualifier))
		assert.Check(t, is.Equal(lt.m.ServiceProvider.IDPMetadata.EntityID, got.NameQualifier))
	}

	t.Run("redirect", func(t *testing.T) {
		lt := newLogoutTest(t, saml.HTTPRedirectBinding)
		resp := lt.startLogout(context.Background(), lt.fullNameIDCookie(t, "index-1"))
		assert.Assert(t, is.Equal(http.StatusFound, resp.Code))
		location, err := url.Parse(resp.Header().Get("Location"))
		assert.NilError(t, err)
		buf, err := testsaml.ParseRedirectRequest(location)
		assert.NilError(t, err)
		var req saml.LogoutRequest
		assert.NilError(t, xml.Unmarshal(buf, &req))
		check(t, lt, req.NameID)
	})

	t.Run("after SOAP failed", func(t *testing.T) {
		var errs []error
		lt, idp := newSOAPStartLogoutTest(t, &errs, saml.HTTPPostBinding)
		idp.Close()
		resp := lt.startLogout(context.Background(), lt.fullNameIDCookie(t, "index-1"))
		m := regexp.MustCompile(`name="SAMLRequest" value="([^"]+)"`).FindStringSubmatch(resp.Body.String())
		assert.Assert(t, is.Len(m, 2), resp.Body.String())
		// html/template escapes "+" in the attribute value.
		buf, err := base64.StdEncoding.DecodeString(regexp.MustCompile(`&#43;`).ReplaceAllString(m[1], "+"))
		assert.NilError(t, err)
		var req saml.LogoutRequest
		assert.NilError(t, xml.Unmarshal(buf, &req))
		check(t, lt, req.NameID)
	})
}

// With RequireLogoutSessionIndex, a session without a SessionIndex is ended
// here, but no LogoutRequest is sent.
func TestHandleStartLogoutRequireSessionIndex(t *testing.T) {
	lt := newLogoutTest(t, saml.HTTPRedirectBinding)
	lt.m.ServiceProvider.RequireLogoutSessionIndex = true
	var errs []error
	lt.m.OnError = func(w http.ResponseWriter, _ *http.Request, err error) {
		errs = append(errs, err)
		w.WriteHeader(http.StatusInternalServerError)
	}

	resp := lt.startLogout(context.Background(), lt.fullNameIDCookie(t))
	assert.Assert(t, is.Len(errs, 1))
	assert.Check(t, is.ErrorIs(errs[0], saml.ErrMissingElement))
	assert.Check(t, is.Equal(http.StatusInternalServerError, resp.Code))
	assert.Check(t, is.Equal("", resp.Header().Get("Location")))
	assertSessionDeleted(t, lt, resp)

	resp = lt.startLogout(context.Background(), lt.fullNameIDCookie(t, "index-1"))
	assert.Check(t, is.Len(errs, 1))
	assert.Check(t, is.Equal(http.StatusFound, resp.Code))
}

// If the IDP lists only algorithms that the NameID cannot be encrypted with,
// the session is ended here too, but no LogoutRequest is sent.
func TestHandleStartLogoutCannotEncryptNameID(t *testing.T) {
	lt := newLogoutTest(t, saml.HTTPRedirectBinding)
	lt.m.ServiceProvider.EncryptLogoutNameID = true
	encryption := &lt.m.ServiceProvider.IDPMetadata.IDPSSODescriptors[0].KeyDescriptors[0]
	encryption.Use = "" // For signing and encryption.
	encryption.EncryptionMethods = []saml.EncryptionMethod{{Algorithm: "http://www.w3.org/2001/04/xmlenc#rsa-1_5"}}
	var errs []error
	lt.m.OnError = func(w http.ResponseWriter, _ *http.Request, err error) {
		errs = append(errs, err)
		w.WriteHeader(http.StatusInternalServerError)
	}

	resp := lt.startLogout(context.Background(), lt.fullNameIDCookie(t, "index-1"))
	assert.Assert(t, is.Len(errs, 1))
	assert.Check(t, is.ErrorIs(errs[0], saml.ErrUnsupported))
	assert.Check(t, is.Equal(http.StatusInternalServerError, resp.Code))
	assert.Check(t, is.Equal("", resp.Header().Get("Location")))
	assertSessionDeleted(t, lt, resp)

	encryption.EncryptionMethods[0].Algorithm = "http://www.w3.org/2009/xmlenc11#rsa-oaep"
	resp = lt.startLogout(context.Background(), lt.fullNameIDCookie(t, "index-1"))
	assert.Check(t, is.Len(errs, 1))
	assert.Check(t, is.Equal(http.StatusFound, resp.Code))
}

// Without IDP metadata there is nowhere to send a LogoutRequest: only the
// local session is ended.
func TestHandleStartLogoutFullNameIDWithoutIDPMetadata(t *testing.T) {
	lt := newLogoutTest(t, saml.HTTPRedirectBinding)
	cookie := lt.fullNameIDCookie(t, "index-1")
	lt.m.ServiceProvider.IDPMetadata = nil

	resp := lt.startLogout(context.Background(), cookie)
	assert.Check(t, is.Equal(http.StatusFound, resp.Code))
	assert.Check(t, is.Equal("/", resp.Header().Get("Location")))
	assertSessionDeleted(t, lt, resp)
}
