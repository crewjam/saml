package saml

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	dsig "github.com/russellhaering/goxmldsig"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// expiringReplayCache is an AssertionReplayCache that does what the
// interface allows: it keeps each record until its expiry has passed by now,
// the clock of the provider that uses it, and no longer.
type expiringReplayCache struct {
	now     func() time.Time
	records map[string]time.Time
}

func (c *expiringReplayCache) Consume(id string, expiresAt time.Time) error {
	now := c.now()
	if recorded, ok := c.records[id]; ok && !now.After(recorded) {
		return ErrAssertionReplayed
	}
	c.records[id] = expiresAt
	return nil
}

// replayAtExpiryCase is one kind of message that a provider accepts only
// once: setClock sets the provider's Clock, setCache its ReplayCache, and
// deliver hands it the same message, issued at issued, each time.
type replayAtExpiryCase struct {
	issued   time.Time
	setClock func(*dsig.Clock)
	setCache func(AssertionReplayCache)
	deliver  func(t *testing.T) error
}

// A message is checked against the time read when it arrives, and reaches the
// ReplayCache only after it has been parsed and verified. If its deadline
// passes in between, the cache may have dropped the record of its first use,
// so the provider must refuse the message itself: an assertion is accepted
// only once for as long as it is valid (saml-profiles §4.1.4.5).
func TestReplayIsRefusedWhenTheDeadlinePassesDuringValidation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T) replayAtExpiryCase
	}{
		{"sp assertion", func(t *testing.T) replayAtExpiryCase {
			e := spcovSetup(t)
			response := e.response()
			response.Assertion = e.assertion()
			buf := spcovSerialize(t, e.idpSign(t, response.Element()))
			return replayAtExpiryCase{
				issued:   spcovNow,
				setClock: func(clock *dsig.Clock) { e.sp.Clock = clock },
				setCache: func(cache AssertionReplayCache) { e.sp.ReplayCache = cache },
				deliver: func(t *testing.T) error {
					_, err := e.sp.ParseXMLResponse(buf, []string{spcovRequestID}, e.sp.AcsURL)
					if err == nil {
						return nil
					}
					return spcovPrivateErr(t, err)
				},
			}
		}},
		{"sp attribute query response", func(t *testing.T) replayAtExpiryCase {
			e := aqSetup(t)
			query := e.aqQuery(t)
			buf := e.aqSOAP(t, query, aqOptions{signResponse: true})
			return replayAtExpiryCase{
				issued:   spcovNow,
				setClock: func(clock *dsig.Clock) { e.sp.Clock = clock },
				setCache: func(cache AssertionReplayCache) { e.sp.ReplayCache = cache },
				deliver: func(t *testing.T) error {
					_, err := e.sp.ParseXMLAttributeQueryResponse(buf, query)
					if err == nil {
						return nil
					}
					return spcovPrivateErr(t, err)
				},
			}
		}},
		{"sp logout request", func(t *testing.T) replayAtExpiryCase {
			e := spcovSetup(t)
			buf := spcovSerialize(t, e.idpSign(t, e.logoutRequest().Element()))
			return replayAtExpiryCase{
				issued:   spcovNow,
				setClock: func(clock *dsig.Clock) { e.sp.Clock = clock },
				setCache: func(cache AssertionReplayCache) { e.sp.ReplayCache = cache },
				deliver: func(t *testing.T) error {
					_, err := e.sp.ValidateLogoutRequest(postRequestBytes(e.sp.SloURL.String(), buf))
					if err == nil {
						return nil
					}
					return spcovPrivateErr(t, err)
				},
			}
		}},
		{"idp authn request", func(t *testing.T) replayAtExpiryCase {
			test := newSignedAuthnRequestTest(t)
			test.IDP.SessionProvider = &mockSessionProvider{
				GetSessionFunc: func(http.ResponseWriter, *http.Request, *IdpAuthnRequest) *Session {
					return &Session{ID: "s", UserName: "alice"}
				},
			}
			var lastErr error
			test.IDP.OnError = func(w http.ResponseWriter, _ *http.Request, status int, err error) {
				lastErr = err
				http.Error(w, http.StatusText(status), status)
			}
			redirectURL, err := test.SP.MakeRedirectAuthenticationRequest("relay")
			assert.NilError(t, err)
			return replayAtExpiryCase{
				issued:   TimeNow(),
				setClock: func(clock *dsig.Clock) { test.IDP.Clock = clock },
				setCache: func(cache AssertionReplayCache) { test.IDP.ReplayCache = cache },
				deliver: func(*testing.T) error {
					lastErr = nil
					test.IDP.ServeSSO(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, redirectURL.String(), nil))
					return lastErr
				},
			}
		}},
		{"idp logout request", func(t *testing.T) replayAtExpiryCase {
			test := newSLOTest(t)
			logoutRequest := test.logoutRequest()
			assert.NilError(t, test.SP.SignLogoutRequest(logoutRequest))
			return replayAtExpiryCase{
				issued:   logoutRequest.IssueInstant,
				setClock: func(clock *dsig.Clock) { test.IDP.Clock = clock },
				setCache: func(cache AssertionReplayCache) { test.IDP.ReplayCache = cache },
				deliver: func(t *testing.T) error {
					req, err := NewIdpLogoutRequest(&test.IDP, test.postRequest(t, logoutRequest))
					assert.NilError(t, err)
					return req.Validate()
				},
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.setup(t)
			deadline := c.issued.Add(MaxIssueDelay)
			cache := &expiringReplayCache{records: map[string]time.Time{}}
			c.setCache(cache)
			// deliver hands the provider the message at arrives; the clock
			// reads recorded by the time the message reaches the cache.
			deliver := func(arrives, recorded time.Time) error {
				c.setClock(dsig.NewFakeClockAt(arrives))
				cache.now = func() time.Time {
					c.setClock(dsig.NewFakeClockAt(recorded))
					return recorded
				}
				return c.deliver(t)
			}

			assert.NilError(t, deliver(c.issued, c.issued))
			assert.Check(t, is.ErrorIs(deliver(c.issued, c.issued), ErrAssertionReplayed))
			// The deadline is inclusive: the record is still held at it.
			assert.Check(t, is.ErrorIs(deliver(deadline, deadline), ErrAssertionReplayed))
			assert.Check(t, is.ErrorIs(deliver(deadline, deadline.Add(time.Nanosecond)), ErrExpired))

			// A first delivery that is recorded in time is accepted; one
			// that is not is refused, since no record of it would be kept.
			cache.records = map[string]time.Time{}
			assert.Check(t, deliver(deadline, deadline))
			cache.records = map[string]time.Time{}
			assert.Check(t, is.ErrorIs(deliver(deadline, deadline.Add(time.Nanosecond)), ErrExpired))
		})
	}
}

// An assertion that answers an attribute query is recorded until its issue
// deadline, which validateAttributeQueryAssertion applies to every one, and
// not until a deadline that only validateAssertion applies: a bearer
// SubjectConfirmationData without NotOnOrAfter is refused in a login, but
// not in the answer to a query.
func TestAttributeQueryAssertionIsRecordedUntilItsIssueDeadline(t *testing.T) {
	e := aqSetup(t)
	cache := memoryReplayCache{}
	e.sp.ReplayCache = cache
	query := e.aqQuery(t)
	buf := e.aqSOAP(t, query, aqOptions{signResponse: true, assertion: func(a *Assertion) {
		a.Subject.SubjectConfirmations = []SubjectConfirmation{{
			Method:                  bearerSubjectConfirmationMethod,
			SubjectConfirmationData: &SubjectConfirmationData{InResponseTo: query.ID},
		}}
	}})

	_, err := e.sp.ParseXMLAttributeQueryResponse(buf, query)
	assert.NilError(t, err)
	assert.Check(t, is.DeepEqual(memoryReplayCache{"id-assertion": spcovNow.Add(MaxIssueDelay)}, cache))

	_, err = e.sp.ParseXMLAttributeQueryResponse(buf, query)
	assert.Check(t, is.ErrorIs(spcovPrivateErr(t, err), ErrAssertionReplayed))
}
