package saml

import (
	"encoding/base64"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// The strings of an assertion are issued unchanged, or the assertion is not
// issued: bytes that are not UTF-8 and characters outside XML (XML 1.0
// §2.2) must not be signed as U+FFFD, since two users would then be issued
// under one NameID.
func TestMakeAssertionElRefusesWhatXMLCannotCarry(t *testing.T) {
	test := idpcovNewTest(t)
	spCert := base64.StdEncoding.EncodeToString(test.SPCertificate.Raw)

	for _, tc := range []struct {
		name    string
		session Session
		policy  *NameIDPolicy
		wantErr string
	}{
		{name: "utf-8", session: Session{NameID: "Jos\U000000e9"}},
		{name: "U+FFFD of its own", session: Session{NameID: "Jos\U0000fffd"}},
		{name: "tab, LF and the last character", session: Session{NameID: "Jos\t\n\U0010ffff"}},

		{name: "iso 8859-1 e acute", session: Session{NameID: "Jos\xe9"}, wantErr: "the text of saml:NameID is not valid UTF-8"},
		{name: "iso 8859-1 e grave", session: Session{NameID: "Jos\xe8"}, wantErr: "the text of saml:NameID is not valid UTF-8"},
		{name: "utf-8 of a surrogate", session: Session{NameID: "Jos\xed\xa0\x80"}, wantErr: "the text of saml:NameID is not valid UTF-8"},
		{name: "NUL", session: Session{NameID: "Jos\x00"}, wantErr: "the text of saml:NameID is not valid UTF-8"},
		{name: "U+0001", session: Session{NameID: "Jos\x01"}, wantErr: "the text of saml:NameID is not valid UTF-8"},
		{name: "U+001F", session: Session{NameID: "Jos\x1f"}, wantErr: "the text of saml:NameID is not valid UTF-8"},
		{name: "U+FFFE", session: Session{NameID: "Jos\U0000fffe"}, wantErr: "the text of saml:NameID is not valid UTF-8"},
		{name: "U+FFFF", session: Session{NameID: "Jos\U0000ffff"}, wantErr: "the text of saml:NameID is not valid UTF-8"},
		{
			// The check has to see the NameID while it is still plaintext.
			name:    "encrypted NameID",
			session: Session{NameID: "Jos\xe9"},
			policy:  nameidPolicy(encryptedNameIDFormat, ""),
			wantErr: "the text of saml:NameID is not valid UTF-8",
		},
		{name: "attribute value", session: Session{NameID: "jose", UserName: "Jos\xe9"}, wantErr: "the text of saml:AttributeValue is not valid UTF-8"},
		{name: "session index", session: Session{NameID: "jose", Index: "session\xff"}, wantErr: "the SessionIndex attribute of saml:AuthnStatement is not valid UTF-8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := nameidRequest(t, test, tc.policy)
			if tc.policy != nil {
				req.SPSSODescriptor.KeyDescriptors = []KeyDescriptor{idpcovCertKeyDescriptor("encryption", spCert)}
			}
			session := tc.session
			session.ID = "x"
			assert.NilError(t, DefaultAssertionMaker{}.MakeAssertion(req, &session))

			err := req.MakeAssertionEl()
			if tc.wantErr != "" {
				assert.Check(t, is.ErrorContains(err, tc.wantErr))
				assert.Check(t, req.AssertionEl == nil)
				assert.Check(t, req.Assertion.Subject.EncryptedID == nil)
				return
			}
			assert.NilError(t, err)
			issued := spcovParse(t, string(spcovSerialize(t, req.AssertionEl)))
			assert.Check(t, is.Equal(tc.session.NameID, issued.FindElement("./Subject/NameID").Text()))
		})
	}
}

func TestIsXMLChars(t *testing.T) {
	for _, s := range []string{"", "jose", "Jos\U000000e9", "\t\n\r ", "\U0000d7ff\U0000e000\U0000fffd", "\U00010000\U0010ffff"} {
		assert.Check(t, isXMLChars(s), "%+q", s)
	}
	for _, s := range []string{"\x00", "\x08", "\x0b", "\x0c", "\x0e", "\x1f", "\U0000fffe", "\U0000ffff", "\xe9", "\xc3", "\xed\xa0\x80", "\xf4\x90\x80\x80"} {
		assert.Check(t, !isXMLChars(s), "%+q", s)
	}
}
