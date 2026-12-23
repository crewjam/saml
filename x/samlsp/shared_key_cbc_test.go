package samlsp_test

import (
	"context"
	"crypto/rsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	dsig "github.com/russellhaering/goxmldsig"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/x/samlsp"
	"github.com/crewjam/saml/xmlenc"
)

// Several IdPs may encrypt to the SP's one decryption key, and a signature
// by one of them does not tell which of them produced a ciphertext. So a
// Config refuses AES-CBC, which anyone can rearrange, even when the
// Response is signed, whichever way it finds the IdP. The Response used
// here is the Okta fixture: signed, with an assertion in AES-256-CBC.
func TestSharedKeyRefusesCBC(t *testing.T) {
	const (
		fixture   = "TestSPCanHandleOktaSignedResponseEncryptedAssertion_"
		entityID  = "http://localhost:8000/saml/metadata"
		acsURL    = "http://localhost:8000/saml/acs"
		requestID = "id-a7364d1e4432aa9085a7a8bd824ea2fa8fa8f684"
	)
	key, cert := fixtureKeyPair(t)
	okta := samlsp.StaticMetadataBytes(coreTestdata(t, fixture+"IDPMetadata"))
	form := url.Values{"SAMLResponse": {strings.TrimSpace(string(coreTestdata(t, fixture+"response")))}}.Encode()
	// The way out that WithIdentityProvider documents for an IdP that
	// cannot use AES-GCM: a decryption key that no other IdP is given.
	ownKey := samlsp.WithServiceProvider(func(sp *saml.ServiceProvider) {
		sp.EncryptionKey, sp.EncryptionCertificate = key.(*rsa.PrivateKey), cert
		sp.DecryptionKeys = nil
		sp.RejectCBCEncryption = false
	})
	// A MetadataFunc that picks the tenant's IdP, as in ExampleMetadataFunc.
	type tenantKey struct{}
	byTenant := func(ctx context.Context) (*saml.EntityDescriptor, error) {
		if ctx.Value(tenantKey{}) != "okta" {
			return nil, errors.New("unknown tenant")
		}
		return okta(ctx)
	}
	sharedKey, sharedCert := newKeyPair(t, "sp-encryption")

	for _, tc := range []struct {
		name    string
		ofNew   samlsp.MetadataFunc
		ctx     func(context.Context) context.Context
		opts    []samlsp.ResponseOption
		ownKey  bool
		refused bool
	}{
		{name: "IdP of New", ofNew: okta, refused: true},
		{name: "IdP of New, relaxed", ofNew: okta, opts: []samlsp.ResponseOption{allowCBC}},
		{
			name: "MetadataFunc that picks the IdP", ofNew: byTenant,
			ctx:     func(ctx context.Context) context.Context { return context.WithValue(ctx, tenantKey{}, "okta") },
			refused: true,
		},
		{name: "WithIdentityProvider", opts: []samlsp.ResponseOption{samlsp.WithIdentityProvider(okta)}, refused: true},
		{
			name:    "IdentityProviderContext",
			ctx:     func(ctx context.Context) context.Context { return samlsp.IdentityProviderContext(ctx, okta) },
			refused: true,
		},
		{name: "WithIdentityProvider, beside an IdP of New", ofNew: okta, opts: []samlsp.ResponseOption{samlsp.WithIdentityProvider(okta)}, refused: true},
		{name: "WithIdentityProvider, with a key of its own", ownKey: true, opts: []samlsp.ResponseOption{samlsp.WithIdentityProvider(okta), ownKey}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encryptionKey := samlsp.WithEncryptionKey(key.(*rsa.PrivateKey), cert)
			if tc.ownKey {
				encryptionKey = samlsp.WithEncryptionKey(sharedKey, sharedCert)
			}
			cfg, err := samlsp.New(entityID, tc.ofNew,
				samlsp.WithACSURL(acsURL),
				encryptionKey,
				samlsp.WithClock(dsig.NewFakeClockAt(time.Date(2020, 3, 3, 19, 24, 28, 0, time.UTC))),
				samlsp.WithAlgorithmPolicy(nil)) // The fixtures' SP key has 1024 bits.
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(http.MethodPost, acsURL, strings.NewReader(form))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}
			a, err := cfg.ParseResponse(ctx, r, append(tc.opts, samlsp.WithRequestID(requestID))...)
			if tc.refused {
				if !errors.Is(err, saml.ErrUnsupported) || !strings.Contains(errors.Unwrap(err).Error(), "RejectCBCEncryption") {
					t.Fatalf("err = %v (%v), want RejectCBCEncryption to refuse it with saml.ErrUnsupported", err, errors.Unwrap(err))
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseResponse: %v (%v)", err, errors.Unwrap(err))
			}
			if a.Subject != "testuser@testrsc.com" {
				t.Errorf("subject %q", a.Subject)
			}
		})
	}
}

// The SP metadata lists the CBC ciphers only if the SP accepts them, for the
// next encryption key as well. An IdP that chooses its cipher from the
// metadata then encrypts with AES-GCM.
func TestMetadataListsCBCOnlyIfAccepted(t *testing.T) {
	listsCBC := func(cfg *samlsp.Config) bool {
		n, cbc := 0, 0
		for _, kd := range cfg.Metadata(t.Context()).SPSSODescriptors[0].KeyDescriptors {
			if kd.Use != "encryption" {
				continue
			}
			if !slices.ContainsFunc(kd.EncryptionMethods, func(m saml.EncryptionMethod) bool {
				return m.Algorithm == xmlenc.AES256GCM.Algorithm()
			}) {
				t.Errorf("the metadata does not list AES-256-GCM: %v", kd.EncryptionMethods)
			}
			n++
			if slices.ContainsFunc(kd.EncryptionMethods, func(m saml.EncryptionMethod) bool {
				return strings.HasSuffix(m.Algorithm, "-cbc")
			}) {
				cbc++
			}
		}
		if n != 2 || cbc != 0 && cbc != n {
			t.Fatalf("the metadata has %d encryption keys, %d of them with CBC", n, cbc)
		}
		return cbc > 0
	}
	ti := newTestIDP(t)
	encKey, encCert := newKeyPair(t, "sp-encryption")

	nextKey, nextCert := newKeyPair(t, "sp-next-encryption")
	next, decryptNext := samlsp.WithNextEncryptionCertificates(nextCert), samlsp.WithDecryptionKeys(nextKey)

	if !listsCBC(newTestConfig(t, ti, samlsp.WithEncryptionKey(encKey, encCert), next, decryptNext, allowCBC)) {
		t.Error("an SP that accepts AES-CBC does not list it")
	}
	cfg := newTestConfigWithIDP(t, ti, nil, samlsp.WithEncryptionKey(encKey, encCert), next, decryptNext)
	if listsCBC(cfg) {
		t.Error("an SP that refuses AES-CBC lists it")
	}
	idp := samlsp.WithIdentityProvider(staticIDP(ti))
	msg, err := cfg.AuthnRequest(t.Context(), "s", idp)
	if err != nil {
		t.Fatal(err)
	}
	acs := login(t, ti, msg)
	if !strings.Contains(decodedResponse(t, acs), xmlenc.AES256GCM.Algorithm()) {
		t.Fatal("the IdP did not encrypt the assertion with AES-256-GCM")
	}
	if _, err := cfg.ParseResponse(t.Context(), acs, samlsp.WithRequestID(msg.ID), idp); err != nil {
		t.Fatalf("ParseResponse: %v (%v)", err, errors.Unwrap(err))
	}
}

// The next encryption key lists only what the AlgorithmPolicy allows, too.
func TestMetadataNextEncryptionKeyFollowsAlgorithmPolicy(t *testing.T) {
	encKey, encCert := newKeyPair(t, "sp-encryption")
	nextKey, nextCert := newKeyPair(t, "sp-next-encryption")
	cfg := newTestConfig(t, newTestIDP(t), samlsp.WithEncryptionKey(encKey, encCert),
		samlsp.WithNextEncryptionCertificates(nextCert), samlsp.WithDecryptionKeys(nextKey),
		samlsp.WithAlgorithmPolicy(&saml.AlgorithmPolicy{BlockCiphers: []string{xmlenc.AES256GCM.Algorithm()}}))
	n := 0
	for _, kd := range cfg.Metadata(t.Context()).SPSSODescriptors[0].KeyDescriptors {
		if kd.Use != "encryption" {
			continue
		}
		n++
		for _, m := range kd.EncryptionMethods {
			if strings.Contains(m.Algorithm, "#aes") && m.Algorithm != xmlenc.AES256GCM.Algorithm() {
				t.Errorf("encryption key %d lists %s", n, m.Algorithm)
			}
		}
	}
	if n != 2 {
		t.Fatalf("the metadata has %d encryption keys, want 2", n)
	}
}
