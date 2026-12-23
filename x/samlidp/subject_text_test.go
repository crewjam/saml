package samlidp_test

import (
	"context"
	"strings"
	"testing"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/x/samlidp"
	"github.com/crewjam/saml/x/samlsp"
)

// Response asserts each string of the Subject unchanged or returns an
// error: what XML cannot carry (XML 1.0 §2.2) is not signed as U+FFFD,
// which would let two users be asserted as the same one.
func TestSubjectText(t *testing.T) {
	p := newPair(t, nil, []samlsp.Option{samlsp.WithNameIDFormat(saml.UnspecifiedNameIDFormat)})
	_, req, err := p.parse(t)
	if err != nil {
		t.Fatal(err)
	}
	nameID := func(name string) samlidp.Subject {
		subject := testSubject
		subject.NameID, subject.NameIDFormat = name, saml.UnspecifiedNameIDFormat
		return subject
	}
	sessionIndex := func(index string) samlidp.Subject {
		subject := nameID("jose")
		subject.SessionIndex = index
		return subject
	}
	attribute := func(value string) samlidp.Subject {
		subject := nameID("jose")
		subject.Attributes = []samlidp.Attribute{{Name: "uid", Values: []string{value}}}
		return subject
	}
	withNameID := func(name string) samlidp.ResponseOption {
		return samlidp.WithAssertion(func(a *saml.Assertion) error {
			a.Subject.NameID.Value = name
			return nil
		})
	}

	for _, tc := range []struct {
		name    string
		subject samlidp.Subject
		opts    []samlidp.ResponseOption
		refused bool
	}{
		{name: "utf-8", subject: nameID("Jos\U000000e9")},
		{name: "U+FFFD of its own", subject: nameID("Jos\U0000fffd")},
		{name: "iso 8859-1 e acute", subject: nameID("Jos\xe9"), refused: true},
		{name: "iso 8859-1 e grave", subject: nameID("Jos\xe8"), refused: true},
		{name: "NUL", subject: nameID("Jos\x00"), refused: true},
		{name: "U+0001", subject: nameID("Jos\x01"), refused: true},
		{name: "U+FFFF", subject: nameID("Jos\U0000ffff"), refused: true},
		{name: "session index", subject: sessionIndex("session\xff"), refused: true},
		{name: "attribute value", subject: attribute("Jos\xe9"), refused: true},
		{name: "WithAssertion", subject: nameID("jose"), opts: []samlidp.ResponseOption{withNameID("Jos\xe9")}, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg, err := p.idp.Response(context.Background(), req, tc.subject, tc.opts...)
			if tc.refused {
				if err == nil {
					t.Fatalf("the subject is asserted, with the NameID %+q", decodeResponse(t, msg).Assertion.Subject.NameID.Value)
				}
				if !strings.Contains(err.Error(), "is not valid UTF-8 or has a character that XML does not allow") {
					t.Fatal(err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := decodeResponse(t, msg).Assertion.Subject.NameID.Value; got != tc.subject.NameID {
				t.Errorf("the NameID %+q is asserted as %+q", tc.subject.NameID, got)
			}
		})
	}
}
