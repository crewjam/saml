package saml

import (
	"errors"
	"testing"
	"time"

	dsig "github.com/russellhaering/goxmldsig"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

const secondAssertionID = "id-assertion-2"

// twoAssertionResponse returns a Response signed by the IdP with two login
// assertions, each signed as well, after edit has changed them.
func twoAssertionResponse(t *testing.T, e *spcovEnv, edit func(first, second *Assertion)) []byte {
	t.Helper()
	first, second := e.assertion(), e.assertion()
	second.ID = secondAssertionID
	edit(first, second)
	el := e.response().Element()
	el.AddChild(e.idpSign(t, first.Element()))
	el.AddChild(e.idpSign(t, second.Element()))
	return spcovSerialize(t, e.idpSign(t, el))
}

// rewrapAssertion returns an unsigned Response that holds only the signed
// assertion with the given ID of responseXML, which takes no key to make.
func rewrapAssertion(t *testing.T, e *spcovEnv, responseXML []byte, id string) []byte {
	t.Helper()
	assertionEl := spcovParse(t, string(responseXML)).FindElement("./Assertion[@ID='" + id + "']")
	assert.Assert(t, assertionEl != nil)
	el := e.response().Element()
	el.AddChild(assertionEl.Copy())
	return spcovSerialize(t, el)
}

// saml-profiles §4.1.4.5: "The service provider MUST ensure that bearer
// assertions are not replayed". Every valid assertion of an accepted
// response is recorded, not only the one returned, so none of them is
// accepted afterwards: not in a response of its own, and not in the same
// response once the one returned has expired.
func TestParseResponseRecordsEveryValidAssertion(t *testing.T) {
	// The first assertion expires 30 seconds before the second.
	firstIssued := spcovNow.Add(-30 * time.Second)
	firstExpired := firstIssued.Add(MaxIssueDelay + time.Second)

	cases := []struct {
		name   string
		replay func(t *testing.T, e *spcovEnv, response []byte) []byte
		now    time.Time
	}{
		{"the same response", func(_ *testing.T, _ *spcovEnv, response []byte) []byte {
			return response
		}, spcovNow},
		{"the returned assertion in a response of its own", func(t *testing.T, e *spcovEnv, response []byte) []byte {
			return rewrapAssertion(t, e, response, "id-assertion")
		}, spcovNow},
		{"the other assertion in a response of its own", func(t *testing.T, e *spcovEnv, response []byte) []byte {
			return rewrapAssertion(t, e, response, secondAssertionID)
		}, spcovNow},
		{"the same response once the returned assertion has expired", func(_ *testing.T, _ *spcovEnv, response []byte) []byte {
			return response
		}, firstExpired},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := spcovSetup(t)
			cache := memoryReplayCache{}
			e.sp.ReplayCache = cache
			response := twoAssertionResponse(t, e, func(first, _ *Assertion) {
				first.IssueInstant = firstIssued
			})

			assertion, err := e.sp.ParseXMLResponse(response, []string{spcovRequestID}, e.sp.AcsURL)
			assert.NilError(t, err)
			assert.Check(t, is.Equal("id-assertion", assertion.ID))
			assert.Check(t, is.DeepEqual(cache, memoryReplayCache{
				"id-assertion":    firstIssued.Add(MaxIssueDelay),
				secondAssertionID: spcovNow.Add(MaxIssueDelay),
			}))

			e.sp.Clock = dsig.NewFakeClockAt(c.now)
			_, err = e.sp.ParseXMLResponse(c.replay(t, e, response), []string{spcovRequestID}, e.sp.AcsURL)
			assert.Check(t, errors.Is(replayPrivateErr(t, err), ErrAssertionReplayed), "got %v", err)
		})
	}
}

// An assertion that is not valid yet is not recorded with the valid ones, and
// would be accepted in a response of its own once it is valid. A response
// with one beside a valid assertion is therefore refused, and nothing of it
// is recorded. Without a ReplayCache it is accepted, as before.
func TestParseResponseRefusesAssertionNotYetValidBesideValidOne(t *testing.T) {
	e := spcovSetup(t)
	response := twoAssertionResponse(t, e, func(_, second *Assertion) {
		second.Conditions.NotBefore = spcovNow.Add(MaxClockSkew + time.Second)
	})

	assertion, err := e.sp.ParseXMLResponse(response, []string{spcovRequestID}, e.sp.AcsURL)
	assert.NilError(t, err)
	assert.Check(t, is.Equal("id-assertion", assertion.ID))

	cache := memoryReplayCache{}
	e.sp.ReplayCache = cache
	_, err = e.sp.ParseXMLResponse(response, []string{spcovRequestID}, e.sp.AcsURL)
	assert.Check(t, errors.Is(replayPrivateErr(t, err), ErrNotYetValid), "got %v", err)
	assert.Check(t, is.Len(cache, 0))
}
