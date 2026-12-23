package idpartifact_test

import (
	"crypto"
	"crypto/x509"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/x/samlidp"
	"github.com/crewjam/saml/x/samlidp/idpartifact"
)

// This example answers SPs that ask for the HTTP-Artifact binding by
// artifact, and the others with HTTP-POST.
func Example() {
	var (
		key  crypto.Signer
		cert *x509.Certificate
		sps  samlidp.ServiceProviderFunc
		// loggedIn returns the ID of the user of r, if they are logged in.
		loggedIn func(r *http.Request) (string, bool)
		// loginTime returns the time at which the user of r logged in.
		loginTime func(r *http.Request) time.Time
	)

	config, err := samlidp.New("https://idp.example.com/saml/metadata", sps,
		samlidp.WithSigningKey(key, cert),
		idpartifact.ResolutionService("https://idp.example.com/saml/artifact", 1))
	if err != nil {
		log.Print(err)
		return
	}
	binding, err := idpartifact.New(config, idpartifact.NewMemoryStore(), 1)
	if err != nil {
		log.Print(err)
		return
	}
	binding.Form = true // keep the artifact out of URLs
	http.Handle(binding.Path(), binding)

	artifacts := samlidp.WithCustomBinding(binding)
	http.HandleFunc(config.SSOPath(), func(w http.ResponseWriter, r *http.Request) {
		req, err := config.ParseAuthnRequest(r.Context(), r, artifacts)
		var status *saml.StatusError
		if errors.As(err, &status) && req != nil {
			if msg, err := config.ErrorResponse(r.Context(), req, status, artifacts); err == nil {
				msg.Write(w)
			}
			return
		}
		if err != nil {
			http.Error(w, "invalid login request", http.StatusBadRequest)
			return
		}
		user, ok := loggedIn(r)
		// A request with ForceAuthn wants the user to log in again, even
		// if they already have a session (saml-core §3.4.1).
		if !ok || req.ForceAuthn {
			http.Redirect(w, r, "/login", http.StatusFound) // and keep req; see samlidp
			return
		}
		// AuthnInstant is when the user logged in to this session, which
		// is not the time of this request (saml-core §2.7.2).
		msg, err := config.Response(r.Context(), req, samlidp.Subject{
			NameID: user, NameIDFormat: saml.PersistentNameIDFormat, AuthnInstant: loginTime(r),
		}, artifacts)
		if err != nil {
			http.Error(w, "cannot answer the login request", http.StatusInternalServerError)
			return
		}
		msg.Write(w)
	})
}
