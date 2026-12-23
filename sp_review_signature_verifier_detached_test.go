package saml

import (
	"encoding/base64"
	"errors"
	"testing"

	dsig "github.com/russellhaering/goxmldsig"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// With a SignatureVerifier set, it is the verifier that says which IDP
// signatures the service provider accepts, and all it can be shown is an XML
// signature. The detached signatures of the HTTP-Redirect and
// HTTP-POST-SimpleSign bindings must therefore be refused, not accepted from
// whichever signing certificate the IDP metadata lists while the verifier is
// never asked.
func TestSPSignatureVerifierRefusesDetachedSignatures(t *testing.T) {
	e := spcovSetup(t)
	logoutRequest := spcovSerialize(t, e.logoutRequest().Element())
	logoutResponse := e.unsignedLogoutResponse(t)
	response := e.simpleSignResponseXML(t, nil)
	acs, slo := e.sp.AcsURL.String(), e.sp.SloURL.String()

	redirect := func(param string, xml []byte) redirectQuery {
		return redirectQuery{param: param, xml: xml, sigAlg: dsig.RSASHA256SignatureMethod, key: e.idpKey}
	}
	simpleSign := func(param string, xml []byte) simpleSignMsg {
		return simpleSignMsg{param: param, xml: xml, sigAlg: dsig.RSASHA256SignatureMethod, key: e.idpKey}
	}

	fingerprintAlgorithm := "http://www.w3.org/2001/04/xmlenc#sha256"
	idpFingerprint, err := fingerprint(e.idpCert, fingerprintAlgorithm)
	assert.NilError(t, err)
	fingerprintSP := *e.sp
	fingerprintSP.IDPCertificateFingerprint = &idpFingerprint
	fingerprintSP.IDPCertificateFingerprintAlgorithm = &fingerprintAlgorithm
	idpKeyInfo := base64.StdEncoding.EncodeToString([]byte(`<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>` +
		base64.StdEncoding.EncodeToString(e.idpCert.Raw) + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo>`))

	for _, tc := range []struct {
		name     string
		sp       ServiceProvider
		validate func(t *testing.T, sp *ServiceProvider) error
	}{
		{"redirect logout request", *e.sp, func(t *testing.T, sp *ServiceProvider) error {
			_, err := sp.ValidateLogoutRequest(redirectRequest(sp, redirect("SAMLRequest", logoutRequest).build(t)))
			return err
		}},
		{"redirect logout response", *e.sp, func(t *testing.T, sp *ServiceProvider) error {
			return sp.ValidateLogoutResponseRequest(redirectRequest(sp, redirect("SAMLResponse", logoutResponse).build(t)))
		}},
		{"simplesign logout request", *e.sp, func(t *testing.T, sp *ServiceProvider) error {
			_, err := sp.ValidateLogoutRequest(simpleSignPost(t, slo, simpleSign("SAMLRequest", logoutRequest).values(t)))
			return err
		}},
		{"simplesign logout response", *e.sp, func(t *testing.T, sp *ServiceProvider) error {
			return sp.ValidateLogoutResponseRequest(simpleSignPost(t, slo, simpleSign("SAMLResponse", logoutResponse).values(t)))
		}},
		{"simplesign response", *e.sp, func(t *testing.T, sp *ServiceProvider) error {
			_, err := sp.ParseResponse(simpleSignPost(t, acs, simpleSign("SAMLResponse", response).values(t)), []string{spcovRequestID})
			return err
		}},
		{"simplesign response, fingerprint", fingerprintSP, func(t *testing.T, sp *ServiceProvider) error {
			v := simpleSign("SAMLResponse", response).values(t)
			v.Set("KeyInfo", idpKeyInfo)
			_, err := sp.ParseResponse(simpleSignPost(t, acs, v), []string{spcovRequestID})
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sp := tc.sp
			assert.NilError(t, tc.validate(t, &sp))

			verifier := &spcovVerifier{err: errors.New("refused by the verifier")}
			sp.SignatureVerifier = verifier
			err := tc.validate(t, &sp)
			assert.Assert(t, err != nil, "accepted without asking the SignatureVerifier")
			assert.Check(t, is.ErrorIs(spcovPrivateErr(t, err), errSignatureVerifierDetached))
			assert.Check(t, !verifier.called)
		})
	}

	t.Run("an XML signature is still given to the verifier", func(t *testing.T) {
		sp := *e.sp
		verifier := &spcovVerifier{}
		sp.SignatureVerifier = verifier
		q := redirectQuery{param: "SAMLResponse", xml: e.signedLogoutResponse(t, nil)}
		assert.NilError(t, sp.ValidateLogoutResponseRequest(redirectRequest(&sp, q.build(t))))
		assert.Check(t, verifier.called)
	})
}
