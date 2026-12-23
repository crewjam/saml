package saml

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

func testLogoutStateKey(b byte) []byte {
	return bytes.Repeat([]byte{b}, 32)
}

// nameIDsOf returns the NameID values of the pending participants of state.
func nameIDsOf(state *logoutState) []string {
	values := make([]string, 0, len(state.Pending))
	for _, p := range state.Pending {
		if p.NameID != nil {
			values = append(values, p.NameID.Value)
		}
	}
	return values
}

// With LogoutStateKey the whole logout state cookie is encrypted: it holds
// no NameID in the clear, and has room for as many participants as an
// unencrypted one, also with EncryptLogoutNameID.
func TestLogoutStateCookieEncryptedWithKey(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.IDP.LogoutStateKey = testLogoutStateKey(1)
	test.IDP.EncryptLogoutNameID = true
	state := logoutStateWith(t, 40, true)
	nameIDs := nameIDsOf(state)
	cookie := setStateCookie(t, &test.IDP, state)
	assert.Check(t, len(cookie.Value) <= maxLogoutStateCookieValue, "%d bytes", len(cookie.Value))
	assert.Check(t, is.Len(state.Pending, 40))
	assert.Check(t, is.Equal(0, state.Dropped))
	assert.Assert(t, strings.HasPrefix(cookie.Value, logoutStateEncryptedPrefix))

	// Neither the cookie nor what its body would inflate to holds a NameID.
	encoded, _, _ := strings.Cut(strings.TrimPrefix(cookie.Value, logoutStateEncryptedPrefix), ".")
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	assert.NilError(t, err)
	inflated, _ := io.ReadAll(newSaferFlateReader(bytes.NewReader(raw)))
	for _, nameID := range nameIDs {
		assert.Check(t, !strings.Contains(cookie.Value, nameID))
		assert.Check(t, !bytes.Contains(raw, []byte(nameID)))
		assert.Check(t, !bytes.Contains(inflated, []byte(nameID)))
	}

	decoded, err := test.IDP.decodeLogoutState(cookie.Value)
	assert.NilError(t, err)
	assert.Check(t, is.DeepEqual(state.Pending, decoded.Pending))
	assert.Check(t, is.DeepEqual(nameIDs, nameIDsOf(decoded)))

	// Another key, or none, cannot read it.
	test.IDP.LogoutStateKey = testLogoutStateKey(2)
	_, err = test.IDP.decodeLogoutState(cookie.Value)
	assert.Check(t, is.ErrorContains(err, "another LogoutStateKey"))
	test.IDP.LogoutStateKey = nil
	_, err = test.IDP.decodeLogoutState(cookie.Value)
	assert.Check(t, is.ErrorContains(err, "LogoutStateKey is not set"))
}

// The encrypted state is still signed, and its ciphertext authenticated.
func TestLogoutStateEncryptedIsAuthenticated(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.IDP.LogoutStateKey = testLogoutStateKey(1)
	state := logoutStateWith(t, 2, false)
	sealed, err := test.IDP.sealLogoutState([]byte("state"))
	assert.NilError(t, err)
	opened, err := test.IDP.openLogoutState(sealed)
	assert.NilError(t, err)
	assert.Check(t, is.Equal("state", string(opened)))
	sealed[len(sealed)-1] ^= 1
	_, err = test.IDP.openLogoutState(sealed)
	assert.Check(t, is.ErrorContains(err, "cannot decrypt"))
	sealed[len(sealed)-1] ^= 1
	sealed[0] = 2
	_, err = test.IDP.openLogoutState(sealed)
	assert.Check(t, is.ErrorContains(err, "unknown version"))

	cookie := setStateCookie(t, &test.IDP, state)
	tampered := strings.Replace(cookie.Value, logoutStateEncryptedPrefix+"A", logoutStateEncryptedPrefix+"B", 1)
	if tampered == cookie.Value {
		tampered = strings.Replace(cookie.Value, logoutStateEncryptedPrefix, logoutStateEncryptedPrefix+"A", 1)
	}
	_, err = test.IDP.decodeLogoutState(tampered)
	assert.Check(t, is.ErrorContains(err, "signature"))
}

// The encrypted state is sent to the service provider that starts a logout,
// which therefore knows its length. That length does not depend on whether a
// value this service provider picks (the ID and RelayState of its
// LogoutRequest) or is given (the ID of the LogoutRequest that comes with
// the state) repeats the NameID of another participant: none of these values
// is deflated together with the participants' NameIDs.
//
// The length may depend on the NameIDs and on those values, each by itself.
// So the test takes two of each, and compares the two states in which the
// value repeats the NameID with the two in which it does not.
func TestLogoutStateEncryptedLengthHidesNameIDs(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.IDP.LogoutStateKey = testLogoutStateKey(1)
	const nameID1, nameID2 = "employee-830714-c1f0a97be2", "contractor.5529.zk@example.org"
	for _, tc := range []struct {
		name string
		set  func(state *logoutState, value string)
	}{
		{"initiator RelayState", func(state *logoutState, value string) { state.Initiator.RelayState = value }},
		{"initiator request ID", func(state *logoutState, value string) { state.Initiator.RequestID = "id-" + value }},
		{"request ID", func(state *logoutState, value string) { state.RequestID = "id-" + value }},
		{"return URL", func(state *logoutState, value string) { state.ReturnURL = "https://idp.example.com/" + value }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			length := func(nameID, value string) int {
				pending := logoutStateWith(t, 1, false).Pending
				pending[0].ServiceProviderID = "https://sp2.example.com/saml2/metadata"
				pending[0].NameID = &NameID{Value: nameID}
				pending[0].SessionIndex = "session"
				state := &logoutState{
					Expires:   TimeNow().Add(LogoutStateLifetime),
					Pending:   pending,
					Current:   &SessionParticipant{ServiceProviderID: "https://sp0.example.com/saml2/metadata"},
					RequestID: "id-request-to-sp0",
					Failed:    []string{"https://sp1.example.com/saml2/metadata"},
					Dropped:   1,
					Initiator: &logoutInitiator{
						ServiceProviderID: "https://sp.example.com/saml2/metadata",
						RequestID:         "id-request-from-sp",
						SLOEndpoint:       Endpoint{Binding: HTTPRedirectBinding, Location: "https://sp.example.com/saml2/slo"},
					},
				}
				tc.set(state, value)
				encoded, err := test.IDP.encodeLogoutState(state)
				assert.NilError(t, err)
				decoded, err := test.IDP.decodeLogoutState(encoded)
				assert.NilError(t, err)
				assert.Check(t, is.DeepEqual(state, decoded))
				encoded, _, _ = strings.Cut(strings.TrimPrefix(encoded, logoutStateEncryptedPrefix), ".")
				sealed, err := base64.RawURLEncoding.DecodeString(encoded)
				assert.NilError(t, err)
				return len(sealed)
			}
			repeated := length(nameID1, nameID1) + length(nameID2, nameID2)
			different := length(nameID1, nameID2) + length(nameID2, nameID1)
			assert.Check(t, is.Equal(different, repeated))
		})
	}
}

// The RelayState is still deflated, so one that JSON makes several times as
// long, but that repeats itself, does not take the room of the participants.
func TestLogoutStateEncryptedDeflatesRelayState(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.IDP.LogoutStateKey = testLogoutStateKey(1)
	state := logoutStateWith(t, 2, true)
	state.Initiator = &logoutInitiator{RequestID: "id-request", RelayState: strings.Repeat("&a", 400)}
	cookie := setStateCookie(t, &test.IDP, state)
	decoded, err := test.IDP.decodeLogoutState(cookie.Value)
	assert.NilError(t, err)
	assert.Check(t, is.Len(decoded.Pending, 2))
	assert.Check(t, is.Equal(state.Initiator.RelayState, decoded.Initiator.RelayState))
}

// The same as seen from outside, through ServeSLO. A service provider sends
// two LogoutRequests whose RelayStates are the same digits in another
// order, one of them being the NameID of the user at another service
// provider. It gets logout state cookies of one length for both.
func TestLogoutStateCookieLengthHidesNameIDFromInitiator(t *testing.T) {
	pt := newPropagationTest(t)
	pt.idp.LogoutStateKey = testLogoutStateKey(1)
	pt.idp.AssertionMaker = idpcovAssertionMakerFunc(func(req *IdpAuthnRequest, session *Session) error {
		err := DefaultAssertionMaker{}.MakeAssertion(req, session)
		if err == nil && req.ServiceProviderMetadata.EntityID == pt.sps[2].MetadataURL.String() {
			req.Assertion.Subject.NameID.Value = "employee-830714"
		}
		return err
	})
	pt.login(t, pt.sps...)
	initiator := pt.sps[0] // the LogoutRequest goes to sps[1] first, which leaves sps[2] pending
	req, err := initiator.MakeLogoutRequest(pt.idp.LogoutURL.String(), "alice@example.com")
	assert.NilError(t, err)
	cookieLength := func(relayState string) int {
		pt.sessions.ended = false                         // as if the user had logged in again
		pt.idp.Rand = bytes.NewReader(make([]byte, 1000)) // so that the IDs are the same in each call
		u, err := initiator.RedirectLogoutRequestURL(req, relayState)
		assert.NilError(t, err)
		w := httptest.NewRecorder()
		pt.idp.ServeSLO(w, httptest.NewRequest(http.MethodGet, u.String(), nil))
		cookies := w.Result().Cookies()
		assert.Assert(t, is.Len(cookies, 1), w.Body.String())
		assert.Assert(t, strings.HasPrefix(cookies[0].Value, logoutStateEncryptedPrefix))
		state, err := pt.idp.decodeLogoutState(cookies[0].Value)
		assert.NilError(t, err)
		assert.Check(t, is.DeepEqual([]string{"employee-830714"}, nameIDsOf(state)))
		assert.Check(t, is.Equal(relayState, state.Initiator.RelayState))
		return len(cookies[0].Value)
	}
	assert.Check(t, is.Equal(cookieLength("employee-417038"), cookieLength("employee-830714")))
}

// An encrypted state from when the whole state was deflated is still read:
// a logout that is under way when the IdP is upgraded can be finished.
func TestLogoutStateEncryptedAllDeflatedIsRead(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.IDP.LogoutStateKey = testLogoutStateKey(1)
	state := logoutStateWith(t, 2, true)
	state.Current = &SessionParticipant{ServiceProviderID: "https://sp0.example.com/saml2/metadata"}
	state.RequestID = "id-" + randomHex(t, 20)
	state.Initiator = &logoutInitiator{ServiceProviderID: "https://sp.example.com/saml2/metadata", RequestID: "id-request", RelayState: "relay"}
	payload, err := json.Marshal(state)
	assert.NilError(t, err)
	var compressed bytes.Buffer
	fw, err := flate.NewWriter(&compressed, flate.BestCompression)
	assert.NilError(t, err)
	_, err = fw.Write(payload)
	assert.NilError(t, err)
	assert.NilError(t, fw.Close())
	sealed, err := test.IDP.sealLogoutState(compressed.Bytes())
	assert.NilError(t, err)
	encoded := logoutStateEncryptedPrefix + base64.RawURLEncoding.EncodeToString(sealed)
	signer, err := test.IDP.logoutStateSigner()
	assert.NilError(t, err)
	digest := sha256.Sum256([]byte(logoutStateSignaturePrefix + encoded))
	signature, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	assert.NilError(t, err)

	decoded, err := test.IDP.decodeLogoutState(encoded + "." + base64.RawURLEncoding.EncodeToString(signature))
	assert.NilError(t, err)
	assert.Check(t, is.DeepEqual(state, decoded))
}

// A key that is not 32 bytes long is refused rather than used.
func TestLogoutStateKeyLength(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.IDP.LogoutStateKey = make([]byte, 16)
	w := httptest.NewRecorder()
	err := test.IDP.setLogoutStateCookie(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/slo", nil), logoutStateWith(t, 1, false))
	assert.Check(t, is.ErrorContains(err, "not 32"))
	assert.Check(t, is.Len(w.Result().Cookies(), 0))
}

// A state written while no key was set is still read once one is, so a
// logout in progress when the key is first set carries on.
func TestLogoutStateUnencryptedReadWithKey(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	state := logoutStateWith(t, 2, false)
	cookie := setStateCookie(t, &test.IDP, state)
	test.IDP.LogoutStateKey = testLogoutStateKey(1)
	decoded, err := test.IDP.decodeLogoutState(cookie.Value)
	assert.NilError(t, err)
	assert.Check(t, is.DeepEqual(state.Pending, decoded.Pending))
}

// Without LogoutStateKey, EncryptLogoutNameID keeps the NameIDs out of the
// cookie by holding EncryptedIDs, of which far fewer fit: the others are
// given up on and counted, as for any state too large for the cookie.
func TestLogoutStateCookieSealedNameIDCapacity(t *testing.T) {
	pt := newPropagationTest(t)
	pt.idp.EncryptLogoutNameID = true
	pt.idp.ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(*http.Request, string) (*EntityDescriptor, error) {
			return pt.sps[0].Metadata(), nil
		},
	}
	state := logoutStateWith(t, 40, true)
	nameIDs := nameIDsOf(state)
	cookie := setStateCookie(t, pt.idp, state)
	assert.Check(t, len(cookie.Value) <= maxLogoutStateCookieValue, "%d bytes", len(cookie.Value))
	assert.Check(t, len(state.Pending) >= 2 && len(state.Pending) < 40, "%d pending", len(state.Pending))
	assert.Check(t, is.Equal(40, len(state.Pending)+state.Dropped))

	decoded, err := pt.idp.decodeLogoutState(cookie.Value)
	assert.NilError(t, err)
	payload, err := json.Marshal(decoded)
	assert.NilError(t, err)
	for _, nameID := range nameIDs {
		assert.Check(t, !strings.Contains(string(payload), nameID))
	}
	for _, p := range decoded.Pending {
		assert.Check(t, p.NameID == nil && p.EncryptedID != "", p.ServiceProviderID)
	}
}

// With LogoutStateKey and EncryptLogoutNameID, a logout through the browser
// sends every service provider an EncryptedID, and the cookie holds the
// NameIDs only encrypted.
func TestIDPInitiatedLogoutWithLogoutStateKey(t *testing.T) {
	pt := newPropagationTest(t)
	pt.idp.EncryptLogoutNameID = true
	pt.idp.LogoutStateKey = testLogoutStateKey(7)
	pt.login(t, pt.sps...)

	w := pt.startLogout(propagationReturnURL)
	cookie := pt.cookieFrom(t, w)
	assert.Check(t, strings.HasPrefix(cookie.Value, logoutStateEncryptedPrefix))
	state, err := pt.idp.decodeLogoutState(cookie.Value)
	assert.NilError(t, err)
	assert.Assert(t, is.Len(state.Pending, len(pt.sps)-1))
	for _, p := range state.Pending {
		// Not sealed one by one: the whole state is encrypted.
		assert.Check(t, p.NameID != nil && p.EncryptedID == "", p.ServiceProviderID)
	}

	w = pt.run(t, w)
	assert.Check(t, is.Equal(propagationReturnURL, w.Header().Get("Location")))
	for _, sp := range pt.sps {
		id := sp.MetadataURL.String()
		reqs := pt.received[id]
		assert.Assert(t, is.Len(reqs, 1), id)
		assert.Check(t, reqs[0].EncryptedID != nil, id)
		assert.Check(t, is.Equal("alice@example.com", reqs[0].NameID.Value), id)
	}
}
