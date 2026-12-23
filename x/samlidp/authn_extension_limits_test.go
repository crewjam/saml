package samlidp_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/x/samlidp"
	"github.com/crewjam/saml/x/samlsp"
)

// Each extension element of a request becomes a document of its own in the
// AuthnRequest, and each document declares again the namespaces it uses
// that were declared outside it. A request must not grow into an
// AuthnRequest many times its size that way: ParseAuthnRequest refuses one
// with more than 64 extension elements, and one whose extensions would be
// over 64 kB larger than the request. The same holds for a request that it
// answers with an error Response.
func TestParseAuthnRequestExtensionLimits(t *testing.T) {
	p := newPair(t, nil, nil)
	ctx := context.Background()
	later, err := samlidp.New(idpEntityID, samlidp.StaticServiceProviders(p.sp.Metadata(ctx)),
		samlidp.WithSigningKey(idpKey, idpCert), samlidp.WithClock(dsig.NewFakeClockAt(time.Now().Add(time.Hour))))
	if err != nil {
		t.Fatal(err)
	}
	// extensions puts n extension elements in the request, all in the
	// namespace uri, declared on the Extensions element.
	extensions := func(n int, uri string) samlsp.AuthnOption {
		return samlsp.WithAuthnRequest(func(req *saml.AuthnRequest) error {
			ext := etree.NewElement("samlp:Extensions")
			ext.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")
			ext.CreateAttr("xmlns:ex", uri)
			for range n {
				ext.CreateElement("ex:Hint")
			}
			req.Extensions = ext
			return nil
		})
	}
	for _, tc := range []struct {
		name    string
		n       int
		uri     string
		refused bool
	}{
		{"64 extensions", 64, "urn:example:ext", false},
		{"65 extensions", 65, "urn:example:ext", true},
		{"3000 extensions", 3000, "urn:example:ext", true},
		{"64 extensions that repeat 500 bytes", 64, strings.Repeat("u", 500), false},
		{"64 extensions that repeat 2 kB", 64, strings.Repeat("u", 2000), true},
		{"3 extensions that repeat 50 kB", 3, strings.Repeat("u", 50000), true},
		{"one extension of 50 kB", 1, strings.Repeat("u", 50000), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg, err := p.sp.AuthnRequest(ctx, "rs", extensions(tc.n, tc.uri))
			if err != nil {
				t.Fatal(err)
			}
			req, err := p.idp.ParseAuthnRequest(ctx, browserRequest(t, msg))
			// An hour later the same request has expired, and is one to
			// answer with an error Response.
			expired, expiredErr := later.ParseAuthnRequest(ctx, browserRequest(t, msg))
			if tc.refused {
				if req != nil || !errors.Is(err, saml.ErrMalformedMessage) {
					t.Errorf("got a request: %t, and %v, want an error that matches saml.ErrMalformedMessage", req != nil, err)
				}
				if expired != nil || !errors.Is(expiredErr, saml.ErrMalformedMessage) {
					t.Errorf("expired: got a request: %t, and %v, want an error that matches saml.ErrMalformedMessage", expired != nil, expiredErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			status := asStatus(t, expiredErr, saml.StatusRequester, "")
			for name, kept := range map[string]*samlidp.AuthnRequest{"current": req, "expired": expired} {
				if len(kept.Extensions) != tc.n {
					t.Fatalf("%s: kept %d extensions, want %d", name, len(kept.Extensions), tc.n)
				}
				for _, buf := range kept.Extensions {
					doc := etree.NewDocument()
					if err := doc.ReadFromBytes(buf); err != nil {
						t.Fatalf("%s: %v", name, err)
					}
					if root := doc.Root(); root.Tag != "Hint" || root.NamespaceURI() != tc.uri {
						t.Fatalf("%s: got %s in %.40s", name, root.FullTag(), root.NamespaceURI())
					}
				}
			}
			if _, err := p.idp.Response(ctx, req, testSubject); err != nil {
				t.Error(err)
			}
			if _, err := later.ErrorResponse(ctx, expired, status); err != nil {
				t.Error(err)
			}
		})
	}
}
