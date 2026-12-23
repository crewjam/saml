package samlsp

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/crewjam/saml"
)

// bearerAssertion returns an assertion whose Subject has a bearer
// SubjectConfirmation for every ID in inResponseTo, in that order.
func bearerAssertion(inResponseTo ...string) *saml.Assertion {
	subject := &saml.Subject{}
	for _, id := range inResponseTo {
		subject.SubjectConfirmations = append(subject.SubjectConfirmations, saml.SubjectConfirmation{
			Method:                  bearerMethod,
			SubjectConfirmationData: &saml.SubjectConfirmationData{InResponseTo: id},
		})
	}
	return &saml.Assertion{Subject: subject}
}

// Whoever posts a Response picks its RelayState, which no signature covers.
// So the pending login that the RelayState names is finished, and the form
// saved for it posted again, only by an assertion that answers the
// AuthnRequest of that very login (saml-profiles §4.1.4.2). An unsolicited
// assertion, accepted under AllowIDPInitiated, does not do so, and neither
// does the answer to another login pending in the same browser.
func TestRelayStateEndsOnlyAnsweredLogin(t *testing.T) {
	for name, tc := range map[string]struct {
		assertion func(requestID string) *saml.Assertion
		answered  bool
	}{
		"answers the login": {
			assertion: func(requestID string) *saml.Assertion { return bearerAssertion(requestID) },
			answered:  true,
		},
		"one confirmation answers the login": {
			assertion: func(requestID string) *saml.Assertion { return bearerAssertion("id-other", requestID) },
			answered:  true,
		},
		"unsolicited": {
			assertion: func(string) *saml.Assertion { return bearerAssertion("") },
		},
		"answers another login": {
			assertion: func(string) *saml.Assertion { return bearerAssertion("id-other") },
		},
		"no subject confirmation": {
			assertion: func(string) *saml.Assertion { return &saml.Assertion{} },
		},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewMiddlewareTest(t)
			test.Middleware.ServiceProvider.AllowIDPInitiated = true
			store := &MemoryFormReplayStore{}
			test.Middleware.FormReplayStore = store

			// start a login that saves a form, and leave it pending
			start := startAuthFlow(test, formPost("/frob", url.Values{"a": {"b"}}))
			pending := start.Result().Cookies()[0]
			assert.Assert(t, is.Equal("saml_"+testTrackedIndex, pending.Name))

			req := covFormRequest(url.Values{"RelayState": {testTrackedIndex}}, pending)
			tracked, err := test.Middleware.RequestTracker.GetTrackedRequest(req, testTrackedIndex)
			assert.NilError(t, err)

			resp := httptest.NewRecorder()
			test.Middleware.CreateSessionFromAssertion(resp, req, tc.assertion(tracked.SAMLRequestID), "/default")

			var stoppedTracking, session bool
			for _, c := range resp.Result().Cookies() {
				stoppedTracking = stoppedTracking || c.Name == pending.Name
				session = session || c.Name == "ttt"
			}
			_, formLeft, err := store.TakeForm(nil, testTrackedIndex)
			assert.NilError(t, err)

			assert.Check(t, session, "the user of the assertion is logged in")
			assert.Check(t, is.Equal(tc.answered, stoppedTracking), "ends the pending login")
			assert.Check(t, is.Equal(!tc.answered, formLeft), "keeps the saved form")
			if tc.answered {
				assert.Check(t, is.Equal(http.StatusOK, resp.Code))
				assert.Check(t, is.Contains(resp.Body.String(), `<form method="post" action="/frob" id="SAMLReplayForm">`))
				return
			}
			// The RelayState names a login that this browser began, so the
			// user still lands on its page, but by a plain GET redirect.
			assert.Check(t, is.Equal(http.StatusFound, resp.Code))
			assert.Check(t, is.Equal("/frob", resp.Header().Get("Location")))
		})
	}
}

// The same rule end to end, through the ACS and with a signed Response. The
// browser has two pending logins: testdata/saml_response.xml answers one of
// them, but arrives with the RelayState of the other, which saved a form.
func TestRelayStateOfAnotherLogin(t *testing.T) {
	test := NewMiddlewareTest(t)
	store := &MemoryFormReplayStore{}
	test.Middleware.FormReplayStore = store

	// the login tracked under testTrackedIndex, which saved a form
	start := startAuthFlow(test, formPost("/frob", url.Values{"a": {"b"}}))
	otherLogin := start.Result().Cookies()[0]
	assert.Assert(t, is.Equal("saml_"+testTrackedIndex, otherLogin.Name))

	// the login whose AuthnRequest testdata/saml_response.xml answers
	answered, err := test.Middleware.RequestTracker.(CookieRequestTracker).Codec.Encode(TrackedRequest{
		Index:         "answered",
		SAMLRequestID: "id-9e61753d64e928af5a7a341a97f420c9",
		URI:           "/",
	})
	assert.NilError(t, err)

	req := test.acsRequest(t, "/") // posted with RelayState testTrackedIndex
	req.Header.Del("Cookie")
	req.AddCookie(otherLogin)
	req.AddCookie(&http.Cookie{Name: "saml_answered", Value: answered}) //nolint:gosec // G124: a request cookie carries no attributes
	resp := httptest.NewRecorder()
	test.Middleware.ServeHTTP(resp, req)

	assert.Check(t, is.Equal(http.StatusFound, resp.Code), "posts the form of another login")
	assert.Check(t, is.Equal("/frob", resp.Header().Get("Location")))
	for _, c := range resp.Result().Cookies() {
		assert.Check(t, c.Name != otherLogin.Name, "ends another login")
	}
	_, ok, err := store.TakeForm(nil, testTrackedIndex)
	assert.NilError(t, err)
	assert.Check(t, ok, "takes the form of another login")
}

func TestAnswersRequest(t *testing.T) {
	holderOfKey := bearerAssertion("id-1")
	holderOfKey.Subject.SubjectConfirmations[0].Method = "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key"
	noData := bearerAssertion("id-1")
	noData.Subject.SubjectConfirmations[0].SubjectConfirmationData = nil

	for name, tc := range map[string]struct {
		assertion *saml.Assertion
		requestID string
		want      bool
	}{
		"answers the request":                {bearerAssertion("id-1"), "id-1", true},
		"one confirmation answers":           {bearerAssertion("id-0", "id-1"), "id-1", true},
		"answers another request":            {bearerAssertion("id-2"), "id-1", false},
		"not a bearer confirmation":          {holderOfKey, "id-1", false},
		"no SubjectConfirmationData":         {noData, "id-1", false},
		"unsolicited":                        {bearerAssertion(""), "id-1", false},
		"unsolicited, request without an ID": {bearerAssertion(""), "", false},
		"no SubjectConfirmation":             {bearerAssertion(), "id-1", false},
		"no Subject":                         {&saml.Assertion{}, "id-1", false},
		"no assertion":                       {nil, "id-1", false},
	} {
		assert.Check(t, is.Equal(tc.want, answersRequest(tc.assertion, tc.requestID)), name)
	}
}
