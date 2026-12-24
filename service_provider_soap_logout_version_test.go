package saml

import (
	"context"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// soapLogoutBadVersions are Version attributes that are not "2.0"; the
// empty string is an empty attribute, and a missing one is tested apart.
var soapLogoutBadVersions = []string{"", "1.0", "1.1", "2", "2.1", "3.0", " 2.0", "2.0 ", "02.0", "two"}

// A SOAP LogoutRequest whose Version is not 2.0 is refused, as with the
// other bindings, though the IdP signed it, and its ID is not recorded as
// seen: the same request with the right Version is accepted afterwards.
func TestValidateSOAPLogoutRequestVersion(t *testing.T) {
	check := func(t *testing.T, removed bool, version string) {
		e := spcovSetup(t)
		cache := memoryReplayCache{}
		e.sp.ReplayCache = cache
		req := e.logoutRequest()
		req.Version = version
		el := req.Element()
		if removed {
			el.RemoveAttr("Version")
		}
		got, err := e.sp.ValidateSOAPLogoutRequest(soapPost(e.sp.SloURL.String(), spcovSerialize(t, soapEnvelope(e.idpSign(t, el)))))
		assert.Check(t, is.Nil(got))
		privateErr := spcovPrivateErr(t, err)
		assert.Check(t, is.ErrorIs(privateErr, ErrUnsupported))
		assert.Check(t, is.ErrorContains(privateErr, "LogoutRequest Version"))
		assert.Check(t, is.Len(cache, 0))

		got, err = e.sp.ValidateSOAPLogoutRequest(soapPost(e.sp.SloURL.String(), e.idpSignedSOAPLogoutRequest(t, e.logoutRequest())))
		assert.NilError(t, err)
		assert.Check(t, is.Equal(got.ID, req.ID))
		assert.Check(t, is.Len(cache, 1))
	}
	t.Run("missing", func(t *testing.T) { check(t, true, "") })
	for _, version := range soapLogoutBadVersions {
		t.Run("Version "+version, func(t *testing.T) { check(t, false, version) })
	}
}

// A SOAP LogoutResponse whose Version is not 2.0 is refused, though the IdP
// signed it and it answers the request with Success.
func TestSendSOAPLogoutRequestResponseVersion(t *testing.T) {
	check := func(t *testing.T, removed bool, version string) {
		e := spcovSetup(t)
		s := newSOAPLogoutIDPServer(t, e)
		s.respond = func(req *LogoutRequest) []byte {
			resp := e.logoutResponse()
			resp.InResponseTo = req.ID
			resp.Version = version
			el := resp.Element()
			if removed {
				el.RemoveAttr("Version")
			}
			return spcovSerialize(t, soapEnvelope(e.idpSign(t, el)))
		}
		req, err := e.sp.MakeSOAPLogoutRequest(NameID{Value: "alice"})
		assert.NilError(t, err)
		resp, err := e.sp.SendSOAPLogoutRequest(context.Background(), req)
		assert.Check(t, is.Nil(resp))
		privateErr := spcovPrivateErr(t, err)
		assert.Check(t, is.ErrorIs(privateErr, ErrUnsupported))
		assert.Check(t, is.ErrorContains(privateErr, "LogoutResponse Version"))
	}
	t.Run("missing", func(t *testing.T) { check(t, true, "") })
	for _, version := range soapLogoutBadVersions {
		t.Run("Version "+version, func(t *testing.T) { check(t, false, version) })
	}
}

// The signature is checked before the Version: whoever cannot sign as the
// IdP learns nothing else about the message.
func TestSOAPLogoutVersionCheckedAfterSignature(t *testing.T) {
	e := spcovSetup(t)
	key, cert := aqKeyPair(t)

	req := e.logoutRequest()
	req.Version = "1.1"
	_, err := e.sp.ParseXMLSOAPLogoutRequest(spcovSerialize(t, soapEnvelope(spcovSign(t, key, cert, req.Element()))))
	assert.Check(t, is.ErrorIs(spcovPrivateErr(t, err), ErrInvalidSignature))

	resp := e.logoutResponse()
	resp.Version = "1.1"
	_, err = e.sp.ParseXMLSOAPLogoutResponse(spcovSerialize(t, soapEnvelope(spcovSign(t, key, cert, resp.Element()))), &LogoutRequest{ID: resp.InResponseTo})
	assert.Check(t, is.ErrorIs(spcovPrivateErr(t, err), ErrInvalidSignature))
}
