package artifact_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/x/samlsp"
	"github.com/crewjam/saml/x/samlsp/artifact"
	"github.com/crewjam/saml/x/samlsp/slo"
)

// legacyVerifier implements only saml.SignatureVerifier, not
// saml.SignedElementVerifier, so the ServiceProvider returns the element as
// received rather than what the signature covers.
type legacyVerifier struct{}

func (legacyVerifier) VerifySignature(ctx *dsig.ValidationContext, el *etree.Element) error {
	_, err := ctx.Validate(el)
	return err
}

// A namespace declaration added to a signed ArtifactResolve is not covered
// by its exclusive C14N signature. It must not replace the signed
// IssueInstant or Destination, or a captured ArtifactResolve could be
// replayed, or one addressed elsewhere accepted (saml-core §3.2.1).
func TestResolveIgnoresNamespaceDeclarationsNamedAfterAttributes(t *testing.T) {
	idpKey, idpCert := keyPair(t)
	idp := &fakeIDP{key: idpKey, cert: idpCert}
	spKey, spCert := keyPair(t)
	cfg, err := samlsp.New(spEntityID, samlsp.StaticMetadata(idp.metadata()),
		samlsp.WithSigningKey(spKey, spCert), samlsp.SignAuthnRequests,
		slo.Endpoint("https://sp.example.com/saml/slo"),
		artifact.ResolutionService(arsURL, 3),
		samlsp.WithServiceProvider(func(sp *saml.ServiceProvider) { sp.SignatureVerifier = legacyVerifier{} }))
	if err != nil {
		t.Fatal(err)
	}
	b := newBinding(t, cfg, artifact.NewMemoryStore())

	now := time.Now().UTC()
	for name, tc := range map[string]struct {
		signed   func(*saml.ArtifactResolve)
		injected [2]string
	}{
		"stale IssueInstant": {
			signed:   func(r *saml.ArtifactResolve) { r.IssueInstant = now.Add(-24 * time.Hour) },
			injected: [2]string{"xmlns:IssueInstant", now.Format(time.RFC3339)},
		},
		"other Destination": {
			signed:   func(r *saml.ArtifactResolve) { r.Destination = "https://other.example.com/saml/artifact" },
			injected: [2]string{"xmlns:Destination", arsURL},
		},
	} {
		t.Run(name, func(t *testing.T) {
			msg, err := cfg.AuthnRequest(t.Context(), "r", samlsp.WithCustomBinding(b))
			if err != nil {
				t.Fatal(err)
			}
			req := &saml.ArtifactResolve{
				ID: "id-resolve-1", Version: "2.0", IssueInstant: now,
				Issuer:   &saml.Issuer{Value: idpEntityID},
				Artifact: msg.RedirectURL().Query().Get("SAMLart"),
			}
			tc.signed(req)
			signer := dsig.NewDefaultSigningContext(dsig.TLSCertKeyStore{PrivateKey: idp.key, Certificate: [][]byte{idp.cert.Raw}})
			signer.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
			if err := signer.SetSignatureMethod(dsig.RSASHA256SignatureMethod); err != nil {
				t.Fatal(err)
			}
			el, err := signer.SignEnveloped(req.Element())
			if err != nil {
				t.Fatal(err)
			}
			el.CreateAttr(tc.injected[0], tc.injected[1])
			doc := etree.NewDocument()
			doc.SetRoot(el)
			body, err := doc.WriteToString()
			if err != nil {
				t.Fatal(err)
			}
			w := postSOAP(b, soapStart+body+soapEnd)
			if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "Fault") {
				t.Errorf("the AuthnRequest was released: %d %s", w.Code, w.Body.String())
			}
		})
	}
}
