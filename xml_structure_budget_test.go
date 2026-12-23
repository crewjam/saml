package saml

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"testing"
	"time"

	"gotest.tools/v3/assert"

	"github.com/crewjam/saml/internal/xmlroundtrip"
)

// replayedSignatureResponse returns an unsigned Response holding an
// assertion that was validly signed and then given decls namespace
// declarations and elements empty Advice elements. The SignedInfo signature
// still verifies, so the body is canonicalized before the digest fails.
func replayedSignatureResponse(t *testing.T, e *spcovEnv, decls, elements int) []byte {
	t.Helper()
	var b strings.Builder
	for i := 0; i < decls; i++ {
		fmt.Fprintf(&b, ` xmlns:p%d="urn:p%d"`, i, i)
	}
	assertion := string(spcovSerialize(t, e.idpSign(t, e.assertion().Element())))
	assertion = strings.Replace(assertion, "<saml:Assertion ", "<saml:Assertion"+b.String()+" ", 1)
	assertion = strings.Replace(assertion, "</saml:Assertion>", strings.Repeat("<saml:Advice/>", elements)+"</saml:Assertion>", 1)
	return []byte(responseOpen + ">" + responseStatus + assertion + "</samlp:Response>")
}

func parseXMLResponseCost(t *testing.T, e *spcovEnv, buf []byte) (float64, time.Duration, error) {
	t.Helper()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	_, err := e.sp.ParseXMLResponse(buf, []string{spcovRequestID}, e.sp.AcsURL)
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	assert.Assert(t, err != nil)
	return float64(after.TotalAlloc-before.TotalAlloc) / float64(len(buf)), elapsed, spcovPrivateErr(t, err)
}

// A validly signed assertion replayed over a body of many namespace
// declarations and elements cost time and memory quadratic in its size
// (78 KB: 0.3 s and 4,300 bytes per input byte, doubling with each doubling
// of the input) before the digest check failed. Too many declarations in
// scope are now refused before any signature work.
func TestReplayedSignatureWithManyNamespacesRefusedBeforeCanonicalization(t *testing.T) {
	e := spcovSetup(t)
	buf := replayedSignatureResponse(t, e, 1000, 4000)
	perByte, _, err := parseXMLResponseCost(t, e, buf)
	assert.Check(t, errors.Is(err, xmlroundtrip.ErrTooManyNamespaces), "%v", err)
	assert.Check(t, perByte < 100, "allocated %.0f bytes per input byte", perByte)
}

// Within the limit, the cost of the same attack grows linearly.
func TestReplayedSignatureCostBoundedWithinNamespaceLimit(t *testing.T) {
	e := spcovSetup(t)
	buf := replayedSignatureResponse(t, e, xmlroundtrip.MaxNamespacesInScope-8, 20000)
	perByte, elapsed, err := parseXMLResponseCost(t, e, buf)
	assert.Check(t, errors.Is(err, ErrInvalidSignature), "%v", err)
	t.Logf("size %d KB, %v, %.0f bytes per input byte", len(buf)/1024, elapsed, perByte)
	assert.Check(t, perByte < 2000, "allocated %.0f bytes per input byte", perByte)
}

// Once a content key is unwrapped, every EncryptedKey in the KeyInfo of the
// EncryptedData is removed. They were removed one at a time, moving every
// later child each time: 40,000 empty ones (600 KB) after a genuine one, in
// an unsigned Response, cost 4 s, some 25 times what as many elements of
// another name did. Anyone can encrypt to the SP's certificate.
func TestManyEncryptedKeysCostNoMoreThanOtherElements(t *testing.T) {
	e := spcovSetup(t)
	const n = 40000
	encrypted := string(spcovSerialize(t, e.encryptedAssertion(t, []byte(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/>`))))
	cost := func(filler string) time.Duration {
		padded := strings.Replace(encrypted, "</xenc:EncryptedKey>", "</xenc:EncryptedKey>"+strings.Repeat(filler, n), 1)
		_, elapsed, err := parseXMLResponseCost(t, e, []byte(responseOpen+">"+responseStatus+padded+"</samlp:Response>"))
		assert.Check(t, errors.Is(err, errSignatureElementNotPresent), "%v", err) // so it was decrypted
		return elapsed
	}
	// Up to three tries, so that a busy machine does not fail it.
	var others, keys time.Duration
	for try := 0; try < 3; try++ {
		others, keys = cost("<EncryptedKez/>"), cost("<EncryptedKey/>")
		if keys < 5*others {
			break
		}
	}
	assert.Check(t, keys < 5*others, "%d EncryptedKeys took %v, as many other elements %v", n, keys, others)
}

// Every EncryptedKey in every KeyInfo of the EncryptedData is removed,
// whatever its prefix, and nothing else is.
func TestEncryptedKeysRemovedFromKeyInfo(t *testing.T) {
	e := spcovSetup(t)
	encrypted := string(spcovSerialize(t, e.encryptedAssertion(t, []byte(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/>`))))
	for _, tc := range []struct {
		name, before, after string
	}{
		{name: "only the genuine one"},
		{name: "others after it", after: `<EncryptedKey/><!-- c --><ds:KeyName>k</ds:KeyName><xenc:EncryptedKey/> <EncryptedKey><EncryptedKey/></EncryptedKey>`},
		{name: "others around it", before: `<ds:KeyName>k</ds:KeyName><EncryptedKey/> <xenc:EncryptedKey/>`, after: `<!-- c --><EncryptedKey/>`},
		{name: "others in a second KeyInfo", after: `</ds:KeyInfo><ds:KeyInfo><EncryptedKey/><ds:KeyName>k</ds:KeyName><EncryptedKey/>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			padded := strings.Replace(encrypted, "<xenc:EncryptedKey ", tc.before+"<xenc:EncryptedKey ", 1)
			padded = strings.Replace(padded, "</xenc:EncryptedKey>", "</xenc:EncryptedKey>"+tc.after, 1)
			assert.Assert(t, strings.Count(padded, tc.before+"<xenc:EncryptedKey ") == 1 && strings.Contains(padded, "</xenc:EncryptedKey>"+tc.after))
			_, _, err := parseXMLResponseCost(t, e, []byte(responseOpen+">"+responseStatus+padded+"</samlp:Response>"))
			assert.Check(t, errors.Is(err, errSignatureElementNotPresent), "%v", err) // so it was decrypted
		})
	}
}

func TestDeeplyNestedResponseRefused(t *testing.T) {
	e := spcovSetup(t)
	buf := []byte(responseOpen + ">" + strings.Repeat("<a>", xmlroundtrip.MaxDepth) + strings.Repeat("</a>", xmlroundtrip.MaxDepth) + "</samlp:Response>")
	_, err := e.sp.ParseXMLResponse(buf, []string{spcovRequestID}, e.sp.AcsURL)
	assert.Check(t, errors.Is(err, xmlroundtrip.ErrTooDeep), "%v", err)
}

// Checking one element whose attributes each have a namespace prefix of
// their own, which need not be declared, took time quadratic in their
// number, before the signature or even the name of the root element was
// looked at: 7 s for 24,000 attributes (288 KB). Anyone can send such a
// Response to an SP or AuthnRequest to an IdP. It is now refused before its
// attributes are checked.
func TestMessageWithManyPrefixedAttributesRefused(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 24000; i++ {
		fmt.Fprintf(&b, ` p%05d:a=""`, i)
	}
	start := time.Now()

	e := spcovSetup(t)
	_, err := e.sp.ParseXMLResponse([]byte(responseOpen+b.String()+"/>"), []string{spcovRequestID}, e.sp.AcsURL)
	assert.Check(t, errors.Is(err, xmlroundtrip.ErrTooManyAttributes), "%v", err)

	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte("<r" + b.String() + "/>"))}}
	r := httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/sso", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req, err := NewIdpAuthnRequest(&IdentityProvider{}, r)
	assert.NilError(t, err)
	err = req.Validate()
	assert.Check(t, errors.Is(err, ErrMalformedMessage), "%v", err)
	assert.Check(t, errors.Is(err, xmlroundtrip.ErrTooManyAttributes), "%v", err)

	elapsed := time.Since(start)
	assert.Check(t, elapsed < 2*time.Second, "took %s", elapsed)
}
