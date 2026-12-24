package saml

import (
	"crypto/rsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
	"gotest.tools/v3/golden"
)

// signedPostErrTest is an IdP with SendErrorResponses set, and an SP that
// signs its AuthnRequests.
type signedPostErrTest struct {
	*IdentityProviderTest
	sessionAsked bool
}

func newSignedPostErrTest(t *testing.T) *signedPostErrTest {
	t.Helper()
	test := &signedPostErrTest{IdentityProviderTest: idpErrNewTest(t)}
	test.SP.SignatureMethod = dsig.RSASHA256SignatureMethod
	test.IDP.SendErrorResponses = true
	test.IDP.SessionProvider = &mockSessionProvider{GetSessionFunc: func(w http.ResponseWriter, r *http.Request, req *IdpAuthnRequest) *Session {
		test.sessionAsked = true
		return idpcovAliceSession(w, r, req)
	}}
	return test
}

// request returns an AuthnRequest for binding that change was applied to
// before it was signed. Only a request for HTTP-POST has an enveloped
// signature.
func (test *signedPostErrTest) request(t *testing.T, binding string, change func(*AuthnRequest)) *AuthnRequest {
	t.Helper()
	authReq, err := test.SP.MakeAuthenticationRequest(test.IDP.SSOURL.String(), binding, HTTPPostBinding)
	assert.NilError(t, err)
	if change != nil {
		change(authReq)
	}
	authReq.Signature = nil
	if binding == HTTPPostBinding {
		assert.NilError(t, test.SP.SignAuthnRequest(authReq))
	}
	return authReq
}

// serve has the IdP answer r.
func (test *signedPostErrTest) serve(r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	test.IDP.ServeSSO(w, r)
	return w
}

func expiredRequest(req *AuthnRequest) {
	req.IssueInstant = req.IssueInstant.Add(-MaxIssueDelay - time.Minute)
}

func version3Request(req *AuthnRequest) { req.Version = "3.0" }

// A signed request gets the same error Response whichever binding carried
// it (saml-core §3.4.1.4, saml-bindings §3.4.6 and §3.5.6).
func TestIDPServeSSOSignedErrorResponses(t *testing.T) {
	for name, tc := range map[string]struct {
		change                         func(*AuthnRequest)
		topLevel, secondLevel, message string
	}{
		"expired":             {expiredRequest, StatusRequester, "", "the request has expired"},
		"version too high":    {version3Request, StatusVersionMismatch, StatusRequestVersionTooHigh, "SAML version 2.0 is required"},
		"version too low":     {func(req *AuthnRequest) { req.Version = "1.1" }, StatusVersionMismatch, StatusRequestVersionTooLow, "SAML version 2.0 is required"},
		"expired and version": {func(req *AuthnRequest) { expiredRequest(req); version3Request(req) }, StatusRequester, "", "the request has expired"},
	} {
		for _, binding := range []string{HTTPPostBinding, HTTPRedirectBinding, HTTPPostSimpleSignBinding} {
			t.Run(name+"/"+binding, func(t *testing.T) {
				test := newSignedPostErrTest(t)
				authReq := test.request(t, binding, tc.change)
				var r *http.Request
				switch binding {
				case HTTPPostBinding:
					r = postForm(t, authReq.Post("relay"))
				case HTTPRedirectBinding:
					u, err := authReq.Redirect("relay", &test.SP)
					assert.NilError(t, err)
					assert.Check(t, u.Query().Get("Signature") != "")
					r = httptest.NewRequest(http.MethodGet, u.String(), nil)
				default:
					form, err := authReq.SimpleSign("relay", &test.SP)
					assert.NilError(t, err)
					r = postForm(t, form)
				}

				w := test.serve(r)
				assert.Assert(t, is.Equal(w.Code, http.StatusOK), w.Body.String())
				assert.Check(t, !test.sessionAsked)
				el, action, fields := idpErrResponseFromForm(t, w.Body.Bytes())
				assert.Check(t, is.Equal(action, test.SP.AcsURL.String()))
				assert.Check(t, is.DeepEqual(fields["RelayState"], []string{"relay"}))
				idpErrCheckErrorResponse(t, test.IdentityProviderTest, el, authReq.ID, tc.topLevel, tc.secondLevel, tc.message)
				idpErrCheckSPRejects(t, test.IdentityProviderTest, w.Body.Bytes(), []string{authReq.ID}, tc.topLevel)
			})
		}
	}
}

// Validate still refuses a request that ServeSSO answers with an error
// Response, and one that is valid still logs the user in.
func TestIDPSignedPostErrorResponseIsNotAcceptance(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*AuthnRequest)
		want   error
	}{
		"expired": {expiredRequest, ErrExpired},
		"version": {version3Request, ErrUnsupported},
	} {
		test := newSignedPostErrTest(t)
		req, err := NewIdpAuthnRequest(&test.IDP, postForm(t, test.request(t, HTTPPostBinding, tc.change).Post("relay")))
		assert.NilError(t, err, name)
		err = req.Validate()
		assert.Check(t, errors.Is(err, tc.want), "%s: %v", name, err)
		assert.Check(t, !req.RequestSigned, name)
	}

	test := newSignedPostErrTest(t)
	w := test.serve(postForm(t, test.request(t, HTTPPostBinding, nil).Post("relay")))
	assert.Check(t, is.Equal(w.Code, http.StatusOK))
	assert.Check(t, test.sessionAsked)
}

// Everything but the age and the version of the request must still be right
// for it to be answered with more than HTTP 400.
func TestIDPSignedPostErrorResponseKeeps400(t *testing.T) {
	// resigned returns the form of a request signed with another key.
	resigned := func(t *testing.T, test *signedPostErrTest, change func(*AuthnRequest)) []byte {
		sp := test.SP
		sp.Key = mustParsePrivateKey(golden.Get(t, "key_2017.pem")).(*rsa.PrivateKey)
		sp.Certificate = mustParseCertificate(golden.Get(t, "cert_2017.pem"))
		authReq := test.request(t, HTTPPostBinding, change)
		authReq.Signature = nil
		assert.NilError(t, sp.SignAuthnRequest(authReq))
		return authReq.Post("relay")
	}
	// tampered returns the form of a request changed after it was signed.
	tampered := func(change func(*etree.Element)) func(*testing.T, *signedPostErrTest, func(*AuthnRequest)) []byte {
		return func(t *testing.T, test *signedPostErrTest, invalid func(*AuthnRequest)) []byte {
			authReq := test.request(t, HTTPPostBinding, invalid)
			change(authReq.Signature)
			return authReq.Post("relay")
		}
	}
	signed := func(change func(*AuthnRequest)) func(*testing.T, *signedPostErrTest, func(*AuthnRequest)) []byte {
		return func(t *testing.T, test *signedPostErrTest, invalid func(*AuthnRequest)) []byte {
			return test.request(t, HTTPPostBinding, func(req *AuthnRequest) {
				invalid(req)
				change(req)
			}).Post("relay")
		}
	}
	changedLater := func(change func(*AuthnRequest)) func(*testing.T, *signedPostErrTest, func(*AuthnRequest)) []byte {
		return func(t *testing.T, test *signedPostErrTest, invalid func(*AuthnRequest)) []byte {
			authReq := test.request(t, HTTPPostBinding, invalid)
			change(authReq)
			return authReq.Post("relay")
		}
	}
	nothing := func(*AuthnRequest) {}

	for name, tc := range map[string]struct {
		setup func(*signedPostErrTest)
		form  func(*testing.T, *signedPostErrTest, func(*AuthnRequest)) []byte
	}{
		"SendErrorResponses not set": {
			setup: func(test *signedPostErrTest) { test.IDP.SendErrorResponses = false },
			form:  signed(nothing),
		},
		"signed with another key": {form: resigned},
		"ID changed after signing": {
			form: changedLater(func(req *AuthnRequest) { req.ID = "id-other" }),
		},
		"ACS changed after signing": {
			form: changedLater(func(req *AuthnRequest) { req.AssertionConsumerServiceURL += "/other" }),
		},
		"signature value changed": {
			form: tampered(func(sig *etree.Element) {
				value := sig.FindElement("./SignatureValue")
				value.SetText("AAAA" + value.Text()[4:])
			}),
		},
		"signature removed though the IdP wants one": {
			setup: func(test *signedPostErrTest) { test.IDP.WantAuthnRequestsSigned = true },
			form:  changedLater(func(req *AuthnRequest) { req.Signature = nil }),
		},
		"SHA-1 signature refused by policy": {
			setup: func(test *signedPostErrTest) {
				test.SP.SignatureMethod = dsig.RSASHA1SignatureMethod
				test.IDP.RejectSHA1Signatures = true
			},
			form: signed(nothing),
		},
		"unknown service provider": {
			form: signed(func(req *AuthnRequest) { req.Issuer.Value = "https://unknown.example.com/metadata" }),
		},
		"service provider lookup fails": {
			setup: func(test *signedPostErrTest) {
				test.IDP.ServiceProviderProvider = &mockServiceProviderProvider{
					GetServiceProviderFunc: func(*http.Request, string) (*EntityDescriptor, error) { return nil, os.ErrNotExist },
				}
			},
			form: signed(nothing),
		},
		"no issuer":         {form: signed(func(req *AuthnRequest) { req.Issuer = nil })},
		"other destination": {form: signed(func(req *AuthnRequest) { req.Destination = "https://elsewhere.example.com/sso" })},
		"no destination":    {form: signed(func(req *AuthnRequest) { req.Destination = "" })},
		"no ID":             {form: signed(func(req *AuthnRequest) { req.ID = "" })},
		"ACS not in the metadata": {
			form: signed(func(req *AuthnRequest) { req.AssertionConsumerServiceURL = "https://evil.example.com/acs" }),
		},
	} {
		for invalidName, invalid := range map[string]func(*AuthnRequest){"expired": expiredRequest, "version": version3Request} {
			t.Run(name+"/"+invalidName, func(t *testing.T) {
				test := newSignedPostErrTest(t)
				if tc.setup != nil {
					tc.setup(test)
				}
				// Sent to the IdP whatever Destination it names.
				_, fields := formFields(t, tc.form(t, test, invalid))
				w := test.serve(simpleSignPost(t, test.IDP.SSOURL.String(), fields))
				assert.Check(t, is.Equal(w.Code, http.StatusBadRequest))
				assert.Check(t, !strings.Contains(w.Body.String(), "SAMLResponse"))
				assert.Check(t, !test.sessionAsked)
			})
		}
	}

	// The enveloped signature of a request without an ID does not verify, so
	// send one with a signature that is not in the message.
	t.Run("no ID, HTTP-Redirect", func(t *testing.T) {
		test := newSignedPostErrTest(t)
		u, err := test.request(t, HTTPRedirectBinding, func(req *AuthnRequest) {
			expiredRequest(req)
			req.ID = ""
		}).Redirect("relay", &test.SP)
		assert.NilError(t, err)
		w := test.serve(httptest.NewRequest(http.MethodGet, u.String(), nil))
		assert.Check(t, is.Equal(w.Code, http.StatusBadRequest))
	})

	t.Run("in the future and another version", func(t *testing.T) {
		test := newSignedPostErrTest(t)
		w := test.serve(postForm(t, test.request(t, HTTPPostBinding, func(req *AuthnRequest) {
			version3Request(req)
			req.IssueInstant = req.IssueInstant.Add(time.Hour)
		}).Post("relay")))
		assert.Check(t, is.Equal(w.Code, http.StatusBadRequest))
	})
}

// What the signature covers decides, not the fields read before it was
// verified.
func TestIDPSignedPostErrorResponseChecksSignedContent(t *testing.T) {
	// The fields read first are those of a request that is only of another
	// version; the signed ones are what change made.
	parse := func(t *testing.T, change func(*AuthnRequest)) *IdpAuthnRequest {
		t.Helper()
		test := newSignedPostErrTest(t)
		req, err := NewIdpAuthnRequest(&test.IDP, postForm(t, test.request(t, HTTPPostBinding, change).Post("relay")))
		assert.NilError(t, err)
		assert.Assert(t, req.Validate() != nil)
		req.Request.IssueInstant = req.Now
		req.Request.Version = "3.0"
		req.Request.Destination = test.IDP.SSOURL.String()
		return req
	}

	for name, change := range map[string]func(*AuthnRequest){"expired": expiredRequest, "version": version3Request} {
		req := parse(t, change)
		assert.Check(t, req.resolveServiceProvider(req.validateFields) != nil, name)
		assert.Check(t, !req.RequestSigned, name)
		assert.Check(t, parse(t, change).validationStatusError(errVersionMismatch) != nil, name)
	}
	for name, change := range map[string]func(*AuthnRequest){
		"in the future":     func(authReq *AuthnRequest) { authReq.IssueInstant = authReq.IssueInstant.Add(time.Hour) },
		"other destination": func(authReq *AuthnRequest) { authReq.Destination = "https://elsewhere.example.com/sso" },
	} {
		req := parse(t, change)
		assert.Check(t, req.validationStatusError(errVersionMismatch) == nil, name)
	}
}
