package saml

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// retentionReplayCache is an AssertionReplayCache that forgets a record once
// the expiry it was recorded with has passed, the way a store with a TTL
// does.
type retentionReplayCache struct {
	now     func() time.Time
	expires map[string]time.Time
}

func (c retentionReplayCache) Consume(id string, expiresAt time.Time) error {
	if until, ok := c.expires[id]; ok && !c.now().After(until) {
		return ErrAssertionReplayed
	}
	c.expires[id] = expiresAt
	return nil
}

// There is no time in an artifact, and only the IdP decides how long it goes
// on resolving one, so the record of a resolved artifact must outlive the
// issue delay, which the record of an assertion need not. The IdP in this
// test resolves the same artifact as often as it is asked and builds a new
// Response every time, which leaves the record of the artifact as the only
// thing between a used SAMLart and a login.
func TestArtifactRecordOutlivesIssueDelay(t *testing.T) {
	for _, tc := range []struct {
		name       string
		issueDelay time.Duration // ServiceProvider.MaxIssueDelay
		after      time.Duration // since the artifact was first resolved
	}{
		{"default issue delay, at its end", 0, MaxIssueDelay},
		{"default issue delay, just past it", 0, MaxIssueDelay + time.Second},
		{"default issue delay, five minutes later", 0, 5 * time.Minute},
		{"default issue delay, at the end of the record", 0, 10 * time.Minute},
		{"short issue delay, just past it", time.Second, 2 * time.Second},
		{"short issue delay, ten minutes later", time.Second, 10 * time.Minute},
		{"issue delay of two hours, at its end", 2 * time.Hour, 2 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := spcovSetup(t)
			now := spcovNow
			e.sp.Clock = dsig.NewFakeClockAt(now)
			e.sp.MaxIssueDelay = tc.issueDelay
			e.sp.AllowIDPInitiated = true
			e.sp.ReplayCache = retentionReplayCache{
				now:     func() time.Time { return now },
				expires: map[string]time.Time{},
			}
			resolved := 0
			e.sp.HTTPClient = &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				doc := etree.NewDocument()
				if _, err := doc.ReadFrom(r.Body); err != nil {
					return nil, err
				}
				resolved++
				el := e.artifactResponseEl(t, doc.FindElement("//ArtifactResolve").SelectAttrValue("ID", ""), true, func(ar *ArtifactResponse) {
					a := ar.Response.Assertion
					a.ID = fmt.Sprintf("id-assertion-%d", resolved)
					ar.IssueInstant, ar.Response.IssueInstant, a.IssueInstant = now, now, now
					ar.Response.InResponseTo = ""
					a.Subject.SubjectConfirmations[0].SubjectConfirmationData.InResponseTo = ""
					a.Subject.SubjectConfirmations[0].SubjectConfirmationData.NotOnOrAfter = now.Add(5 * time.Minute)
					a.Conditions.NotBefore = now.Add(-time.Minute)
					a.Conditions.NotOnOrAfter = now.Add(5 * time.Minute)
					a.AuthnStatements[0].AuthnInstant = now
				})
				w := httptest.NewRecorder()
				_, _ = w.Write(spcovSerialize(t, spcovSOAPEnvelope(el)))
				return w.Result(), nil
			})}

			_, err := e.sp.ParseResponse(spcovArtifactRequest(artifactdecMake(0, artifactdecIDPSourceID(), 0x08)), nil)
			assert.NilError(t, err)

			now = spcovNow.Add(tc.after)
			e.sp.Clock = dsig.NewFakeClockAt(now)
			_, err = e.sp.ParseResponse(spcovArtifactRequest(artifactdecMake(1, artifactdecIDPSourceID(), 0x08)), nil)
			assert.Assert(t, err != nil, "used artifact accepted again")
			privateErr := spcovPrivateErr(t, err)
			assert.Check(t, is.ErrorIs(privateErr, ErrArtifactResolution))
			assert.Check(t, is.ErrorIs(privateErr, ErrAssertionReplayed))
			assert.Check(t, is.Equal(resolved, 2))

			// A different artifact is still accepted.
			_, err = e.sp.ParseResponse(spcovArtifactRequest(artifactdecMake(0, artifactdecIDPSourceID(), 0x09)), nil)
			assert.NilError(t, err)
		})
	}
}
