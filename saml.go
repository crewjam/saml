// Package saml contains a partial implementation of the SAML standard in golang.
// SAML is a standard for identity federation, i.e. either allowing a third party to authenticate your users or allowing third parties to rely on us to authenticate their users.
//
// > Need something to test against? [gosaml.dev] is a free SAML test server built on this library. It gives you throwaway identity providers and service providers in your browser: define users and attributes, imitate Okta, Entra ID or Shibboleth responses, try single logout, and see exactly why a Response was refused. Its source is in [tools/gosamldev].
//
// # Introduction
//
// In SAML parlance an Identity Provider (IDP) is a service that knows how to authenticate users. A Service Provider (SP) is a service that delegates authentication to an IDP. If you are building a service where users log in with someone else's credentials, then you are a Service Provider. This package supports implementing both service providers and identity providers.
//
// The core package contains the implementation of SAML. Service providers should use the package x/samlsp, with x/samlsp/slo for single logout (see Getting Started as a Service Provider). The older package samlsp provides middleware that also keeps sessions; it remains for existing applications. Identity providers built into an existing application can use the experimental package x/samlidp, which verifies AuthnRequests and makes signed Responses while the application keeps its own users, sessions and login pages, with x/samlidp/idpslo for single logout and x/samlidp/idpartifact for the HTTP-Artifact binding. The package samlidp provides a rudimentary IDP service that is useful for testing or as a starting point for other integrations.
//
// # Getting Started as a Service Provider
//
// New service providers should use github.com/crewjam/saml/x/samlsp. It implements the SAML Web Browser SSO profile: it builds requests, verifies responses and serves the SP metadata, and the application keeps its own sessions. It lives under x/ while its API settles.
//
// Each service provider must have an self-signed X.509 key pair established. You can generate your own with something like this:
//
//	openssl req -x509 -newkey rsa:3072 -keyout myservice.key -out myservice.cert -days 365 -nodes -subj "/CN=myservice.example.com"
//
// RSA keys should have at least 3072 bits if signatures made with them must hold up after 2030; 2048 is the least that XML Signature allows. A P-384 key (-newkey ec -pkeyopt ec_paramgen_curve:P-384) also works for signing, if your identity provider supports ECDSA, but identity providers cannot encrypt assertions to it: that needs an RSA key.
//
// We also need an identity provider. In our case, we'll use [samltest.dev], an identity provider designed for testing.
//
// samltest.dev gives each app its own IDP, so first create an app with at least one test user. You can do this on the website or with the [API]:
//
//	curl -X POST https://www.samltest.dev/api/apps \
//	  -H "Content-Type: application/json" \
//	  -d '{"users":[{"email":"john@example.com","firstName":"John","lastName":"Doe"}]}'
//
// The response contains the app's ID (for example app_01kg2nmcmp9gey67b0kxpqm643). The IDP metadata URL for the app is https://www.samltest.dev/apps/<APP_ID>/metadata. Download it once and keep it with the service:
//
//	curl -o idp-metadata.xml https://www.samltest.dev/apps/<APP_ID>/metadata
//
// The IDP metadata names the certificates the service provider trusts to sign assertions, so whoever controls it controls who can log in. Loading it from a file you checked, rather than fetching it at every start, pins the IDP. See Trusting the IDP's metadata for the alternatives.
//
//	package main
//
//	import (
//		"crypto/rand"
//		"crypto/rsa"
//		"crypto/tls"
//		"crypto/x509"
//		"fmt"
//		"log"
//		"net/http"
//		"os"
//
//		"github.com/crewjam/saml/x/samlsp"
//		"github.com/crewjam/saml/x/samlsp/pending"
//	)
//
//	var (
//		config  *samlsp.Config
//		tracker *pending.Tracker
//	)
//
//	func main() {
//		keyPair, err := tls.LoadX509KeyPair("myservice.cert", "myservice.key")
//		if err != nil {
//			log.Fatal(err)
//		}
//		cert, err := x509.ParseCertificate(keyPair.Certificate[0])
//		if err != nil {
//			log.Fatal(err)
//		}
//		key := keyPair.PrivateKey.(*rsa.PrivateKey)
//
//		idpMetadata, err := os.ReadFile("idp-metadata.xml")
//		if err != nil {
//			log.Fatal(err)
//		}
//
//		entityID := "http://localhost:8000/saml/metadata" // the ACS is beside it, at /saml/acs
//		config, err = samlsp.New(entityID, samlsp.StaticMetadataBytes(idpMetadata),
//			samlsp.WithSigningKey(key, cert),
//			samlsp.WithEncryptionKey(key, cert)) // so that the IDP can encrypt assertions
//		if err != nil {
//			log.Fatal(err)
//		}
//		// Remembers each login in progress in a cookie, authenticated with
//		// this key: 32 or more random bytes, the same on every server.
//		tracker, err = pending.New(config, []byte(os.Getenv("SAML_COOKIE_KEY")))
//		if err != nil {
//			log.Fatal(err)
//		}
//
//		http.HandleFunc(config.MetadataPath(), config.ServeMetadata)
//		http.HandleFunc(config.ACSPath(), acs)
//		http.HandleFunc("/login", login)
//		log.Fatal(http.ListenAndServe("localhost:8000", nil))
//	}
//
//	// login sends the browser to the IDP with an AuthnRequest, and remembers
//	// the request's ID in this browser until the IDP answers.
//	func login(w http.ResponseWriter, r *http.Request) {
//		msg, err := config.AuthnRequest(r.Context(), rand.Text())
//		if err == nil {
//			err = tracker.Remember(w, msg, "")
//		}
//		if err != nil {
//			// Log the error; the client only gets a fixed text.
//			log.Printf("cannot start login: %v", err)
//			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
//			return
//		}
//		msg.Write(w)
//	}
//
//	// acs verifies the IDP's Response to the request this browser started.
//	func acs(w http.ResponseWriter, r *http.Request) {
//		login, err := tracker.Find(w, r)
//		if err != nil {
//			http.Error(w, "no login in progress", http.StatusForbidden)
//			return
//		}
//		assertion, err := config.ParseResponse(r.Context(), r, login.ResponseOption())
//		if err != nil {
//			http.Error(w, "login failed", http.StatusForbidden)
//			return
//		}
//		// The login is done: forget it only now, so that a junk Response
//		// posted with this browser's RelayState cannot cancel it.
//		tracker.Forget(w, login)
//		// Start the application's own session here.
//		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
//		fmt.Fprintf(w, "Hello, %s!\n", assertion.Subject)
//	}
//
// Login has two steps. /login sends the browser to the IDP with an AuthnRequest, and x/samlsp/pending remembers the request's ID in a cookie, found again by the RelayState. The ACS checks that the Response answers that request, so a Response is accepted only in the browser that asked for it. The cookie is authenticated with SAML_COOKIE_KEY, and over https it is Secure and SameSite=None, since the IDP's POST to the ACS is a cross-site request. To send the user back where they started, pass the return path to Remember as its data, and check login.Data with redirect.IsSafe (package pkg/redirect) before redirecting to it: browsers read paths such as //evil.example, /\evil.example and /<tab>/evil.example as naming another host. example/trivial is a complete version of this program, with sessions and single logout.
//
// Next we'll have to register our service provider with the identity provider to establish trust from the service provider to the IDP. samltest.dev doesn't take an uploaded metadata file. Instead, set the app's SP ACS URL and SP Entity ID, either under "SAML SP Settings" on https://www.samltest.dev/apps/<APP_ID> or with the API:
//
//	curl -X PUT https://www.samltest.dev/api/apps/<APP_ID> \
//	  -H "Content-Type: application/json" \
//	  -d '{"users":[{"email":"john@example.com","firstName":"John","lastName":"Doe"}],
//	       "spAcsUrl":"http://localhost:8000/saml/acs",
//	       "spEntityId":"http://localhost:8000/saml/metadata"}'
//
// The entity ID is conventionally the URL of the SP metadata, and the ACS is beside it unless WithACSURL says otherwise. MetadataPath and ACSPath give the paths to serve them at. You can view the service provider's metadata at localhost:8000/saml/metadata.
//
// Now you should be able to authenticate. The flow should look like this:
//
//  1. You browse to localhost:8000/login.
//
//  2. You are redirected to https://www.samltest.dev/apps/<APP_ID>/login.
//
//  3. samltest.dev asks which of the app's test users you want to log in as. There is no password.
//
//  4. samltest.dev returns you an HTML document which contains an HTML form setup to POST to localhost:8000/saml/acs. The form is automatically submitted if you have javascript enabled.
//
//  5. The service verifies the Response and greets you by your NameID. A real application starts its session there and redirects to the page the user asked for.
//
// By default the service provider turns on the checks that saml.ServiceProvider leaves off for compatibility, and refuses replayed assertions. See Hardening for what they are and how to relax one for an IDP that needs it.
//
// # Reading the user's name, email and other attributes
//
// ParseResponse returns a verified Assertion. Its NameID (and Subject, the NameID's value) identifies the user, and its Attributes are what the IDP says about them:
//
//	// The first value of an attribute, or "" if it is missing.
//	// Common attribute names are constants in github.com/crewjam/saml/attrname.
//	email := assertion.Attributes.Get(attrname.Mail)
//
//	// Every attribute, with all of its values.
//	for _, attribute := range assertion.Attributes {
//		fmt.Println(attribute.Name, attribute.Values)
//	}
//
//	// Or decode them into a struct, by attribute Name.
//	var user struct {
//		Email   string    `saml:"urn:oid:0.9.2342.19200300.100.1.3"`
//		Groups  []string  `saml:"http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"`
//		Created time.Time `saml:"urn:example:created"`
//	}
//	if err := assertion.DecodeAttributes(&user); err != nil {
//		return err
//	}
//
// Attributes are looked up by their Name, never by FriendlyName, which is only a hint for people. The IDP decides which attributes it sends and what they are called, so if one you expect is missing, check the IDP's attribute release settings; listing every attribute as above shows exactly what you received. DecodeAttributes parses values by the XML Schema rules into strings, bools, numbers, times, durations, bytes and URLs, and calls UnmarshalSAMLAttribute or UnmarshalText on types that have them. A field that holds one value is not filled from an attribute with several, whose order the IDP decides: it returns an error instead, unless the tag says ,first. Use a slice for attributes such as groups.
//
// Attributes the IDP encrypts (EncryptedAttribute) are decrypted with the key of WithEncryptionKey, like an encrypted assertion, and read like the others. An assertion whose Subject identifies the user with a BaseID rather than a NameID is refused unless the Config is made with samlsp.AcceptBaseID; Assertion.BaseID then holds the element, which your code must interpret.
//
// # Logging out
//
// Single logout is in github.com/crewjam/saml/x/samlsp/slo. Configure the SP's SLO endpoint when making the Config, and keep the NameID and session indexes of each login:
//
//	config, err := samlsp.New(entityID, idp,
//		samlsp.WithSigningKey(key, cert), // logout messages are signed
//		slo.Endpoint("http://localhost:8000/saml/slo"))
//	logout, err := slo.New(config)
//	http.HandleFunc(logout.Path(), sloHandler)
//
//	// To log a user out: end the local session first, then tell the IDP.
//	msg, err := logout.Request(ctx, session.NameID, rand.Text(), slo.WithSessionIndex(session.SessionIndexes...))
//	// remember msg.ID in this browser, for ParseResponse
//	msg.Write(w)
//
// The IDP's answer, a LogoutResponse, arrives at the SLO URL, where logout.ParseResponse verifies it. So do LogoutRequests the IDP sends when the user logs out elsewhere: logout.ParseRequest verifies them, the application ends the sessions they name, and logout.Response answers. slo.IsRequest and slo.IsResponse tell the two apart. The SAML single logout profile requires logout messages sent with the HTTP-Redirect or HTTP-POST binding to be signed, and many IDPs enforce it, so give the Config a signing key. With slo.BackChannel, logout messages are also exchanged server to server with the SOAP binding. example/trivial shows the whole flow.
//
// # Trusting the IDP's metadata
//
// The service provider trusts whatever signing certificates the IDP metadata names, so get the metadata from a source you trust. The first argument of samlsp.New is a function that supplies it:
//
// A file kept with the service, as above, with samlsp.StaticMetadataBytes, checked when you download it and updated when the IDP rotates its keys.
//
// Signed metadata. If the IDP (or its federation) signs its metadata, fetch it and check the signature against the metadata signing certificate, obtained out of band:
//
//	idp := samlsp.RemoteMetadata("https://idp.example.com/metadata",
//		samlsp.WithMetadataSigners(idpMetadataSigningCert),
//		samlsp.WithIdentityProviderEntityID("https://idp.example.com/metadata"))
//
// The entity ID must be given, so that another entity signed by the same certificate is not accepted in place of the IDP, and the metadata must have a validUntil, so that an old signed copy is not accepted after it. Only what the signature covers is parsed. An IDP served by this package signs its metadata when IdentityProvider.SignMetadata is set.
//
// An https URL you trust, with samlsp.RemoteMetadata alone. The metadata is then only as trustworthy as that server and its TLS certificate, and a plain http URL can be changed by anyone on the network path.
//
// RemoteMetadata caches the metadata and refreshes it in the background, at least hourly (WithRefreshInterval) and sooner if its cacheDuration or validUntil says so, which picks up rotated keys. Federation metadata (an <EntitiesDescriptor> such as eduGAIN or InCommon publishes) holds many IDPs: choose one with WithIdentityProviderEntityID, or fetch only its entry from the federation's Metadata Query service with samlsp.MDQMetadata. Any function of your own works too, for example one that picks the IDP of the tenant named in the request's context.
//
// # Querying attributes from the IDP
//
// An IDP that is also a SAML attribute authority (for example Shibboleth) can be asked for a user's attributes outside of a login, with an AttributeQuery sent over the SOAP back channel (the Assertion Query/Request profile). This needs an AttributeAuthorityDescriptor with a SOAP AttributeService in the IDP metadata, and the IDP must be willing to answer this service provider:
//
//	// The NameID the IDP issued for the user, as received at login, so that its
//	// Format and qualifiers match what the IDP knows the user by.
//	attributes, err := config.QueryAttributes(ctx, assertion.NameID,
//		samlsp.WithQueriedAttributes(attrname.Mail))
//	if err != nil {
//		return err
//	}
//	fmt.Println(attributes.Get(attrname.Mail))
//
// Leave out WithQueriedAttributes to ask for everything the IDP releases to you. The query is signed with the service provider's key, and the answer is verified as a login is. The result describes the user but does not authenticate them: never start a session from it.
//
// Messages on the SOAP back channel (attribute queries, artifact resolution and SOAP single logout, at both the service provider and the IDP) are sent only to https endpoints: an http endpoint in the peer's metadata is refused with an error matching saml.ErrInsecureSOAPEndpoint (the IDP instead treats it as missing and logs the participant out through the browser if it can). Set AllowInsecureSOAPEndpoints on the ServiceProvider or IdentityProvider to allow plain http, for tests and development only. The SOAP binding has no redirects, so a redirect from a SOAP endpoint is never followed, even with an HTTPClient of your own whose CheckRedirect would follow it: the message, and any TLS client certificate of the client, go only to the endpoint the metadata names.
//
// # Limiting where the service provider connects
//
// The service provider makes HTTP requests to URLs it is given: the metadata URL of RemoteMetadata, MDQMetadata and samlsp.FetchMetadata, and the SOAP endpoints named in the IDP metadata, for artifact resolution, attribute queries and back-channel logout. When the metadata or its URL comes from someone you do not fully trust, such as the administrator of a tenant who registers their own IDP, those requests go wherever they say, including to services on your own network and to your cloud provider's metadata endpoint (server-side request forgery).
//
// So the HTTP clients the package uses when you give none connect only to public addresses. Each address is checked as it is connected to, after DNS resolution, with [code.dny.dev/ssrf]: private, loopback, link-local and the other IANA special-purpose ranges are refused, as are the IPv6 prefixes that embed an IPv4 address, whatever the URL's host name says and wherever a redirect leads. The proxy of the environment (HTTPS_PROXY) is still used, and the connection to the proxy itself is not checked. Since the proxy, not the package, then connects to the target, the target is checked before the request is handed to the proxy: an IP address in the URL must be public, and a host name must resolve, on your server, to public addresses only (a name it cannot resolve is refused). The proxy resolves the name again, so a name that resolves to a public address for you and to a private one for the proxy (DNS rebinding, split-horizon DNS) can still reach the proxy's network: if that matters, make the proxy refuse private destinations too.
//
// To reach an IDP on your own network, such as one on localhost during development, give your own client with samlsp.WithHTTPClient (or the HTTPClient field of ServiceProvider and IdentityProvider, or the argument of samlsp.FetchMetadata). A client you give is used as it is, so if it may be sent to URLs from others, guard its dialer the same way:
//
//	guard := ssrf.New() // public unicast addresses, on ports 80 and 443
//	client := &http.Client{
//		Timeout: 10 * time.Second,
//		Transport: &http.Transport{
//			DialContext: (&net.Dialer{Control: guard.Safe}).DialContext,
//		},
//	}
//
//	idp := samlsp.RemoteMetadata(tenantMetadataURL, samlsp.WithHTTPClient(client))
//	config, err := samlsp.New(entityID, idp, samlsp.WithSigningKey(key, cert),
//		samlsp.WithHTTPClient(client)) // artifact resolution, attribute queries, SOAP logout
//
// An identity provider's back-channel requests, to the SOAP endpoints in service providers' metadata, are guarded the same way unless you give idpslo.WithHTTPClient or IdentityProvider.HTTPClient.
//
// # Hardening
//
// The saml.ServiceProvider that x/samlsp builds turns on checks that the core package leaves off for compatibility. It validates the authentication context, and refuses unknown conditions, AES-CBC encryption, SHA-1 signatures, RSA keys smaller than 2048 bits, expired IDP metadata, non-standard artifacts, and requests whose RelayState is longer than the 80 bytes the bindings allow.
//
// Each accepted assertion and resolved artifact (and, with x/samlsp/slo, each logout request and logout response) is recorded until it expires, and refused if it comes again. By default the record is kept in memory, in a replay.Memory (github.com/crewjam/saml/x/samlsp/replay), which protects a single process; pass samlsp.WithReplayState a record that all processes share when there are several.
//
// Some IDPs need a check relaxed. Microsoft Entra ID with token encryption, and Okta with an encrypted assertion, sign the assertion but not the Response, and encrypt with AES-CBC; older IDPs sign with SHA-1. Have the IDP encrypt with AES-GCM if it can. If not, and no other IDP encrypts to the same key, relax the checks it needs (with several IDPs on one key, one could read what another encrypted):
//
//	config, err := samlsp.New(entityID, idp, samlsp.WithSigningKey(key, cert),
//		samlsp.WithServiceProvider(func(sp *saml.ServiceProvider) {
//			sp.RejectCBCEncryption = false         // the only IDP that encrypts to this key
//			sp.RequireSignedResponseForCBC = false // this IDP signs only assertions
//		}))
//
// # More
//
//   - github.com/crewjam/saml/x/samlsp/artifact sends requests to the IDP with the HTTP-Artifact binding.
//   - example/multitenant is a multi-tenant SP in the manner of Supabase Auth: each tenant registers its own IDP, one Config serves them all with WithIdentityProvider, and logins in progress, the replay record and sessions live in a database (a pretend one), with SP- and IDP-initiated login and single logout.
//   - The [package documentation] and its examples cover the rest: AuthnRequest options such as ForceAuthn and WithAuthnContext, requested attributes and contacts in the SP metadata, signed metadata, and how to build other messages and bindings on it.
//
// # Getting Started as an Identity Provider
//
// An identity provider built into an application should use github.com/crewjam/saml/x/samlidp, with x/samlidp/idpslo for single logout and x/samlidp/idpartifact for the HTTP-Artifact binding. Like x/samlsp, it handles only the protocol: it verifies AuthnRequests and makes signed Responses, and the application keeps its own users, sessions and login pages. example/idp/ is a complete example: a login page and in-memory sessions, a portal for IdP-initiated login, single logout that visits each service provider the session was used for, and service providers trusted by entity ID, whose metadata it fetches. Run it with go run ./example/idp, then go run ./example for a service provider that logs in with it.
//
// The older package samlidp is a stand-alone IdP server with its own users and store, which is useful for testing. It registers service providers from the metadata sent to PUT /services/:id, and does not check signatures on it by default. Set samlidp.Options.SPMetadataCertificates to the service providers' (or their federation's) metadata signing certificates to accept only metadata that is signed with one of them and whose validUntil has not passed; only what the signature covers is stored. Each certificate is trusted for every entity ID, so metadata with the entity ID of a service registered under another :id is then refused with 409 Conflict. A service provider served by this package signs its metadata with ServiceProvider.SignedMetadata.
//
// # Single logout
//
// IdentityProvider.ServeSLO handles SP initiated single logout: serve it at LogoutURL, and set LogoutBindings to []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding} so that the metadata advertises both bindings it accepts. (IdentityProvider.Handler serves it at LogoutURL for you; samlidp serves it at /slo.)
//
// When a service provider sends a LogoutRequest, ServeSLO:
//
// checks that it is well formed, comes from a service provider known to the ServiceProviderProvider, is addressed to LogoutURL, and is still current, and verifies its signature against the signing certificates in the service provider's metadata. With HTTP-Redirect that is a query string signature (SigAlg and Signature); with HTTP-POST an enveloped XML signature. Unsigned or invalid requests are rejected with HTTP 400 and no LogoutResponse, as the SLO profile requires requests to be authenticated.
//
// ends the IdP session, if the SessionProvider also implements the optional SessionInvalidator interface. IdpLogoutRequest.MatchesSession tells whether a Session is one the request names, by its NameID and, if present, SessionIndex (the Session.Index given to the service provider at login):
//
//	func (p *MySessionProvider) InvalidateSession(w http.ResponseWriter, r *http.Request, req *saml.IdpLogoutRequest) error {
//		session := p.lookupSession(r)
//		if req.MatchesSession(session) {
//			return p.deleteSession(w, session) // may set headers, e.g. to expire a cookie
//		}
//		return nil
//	}
//
// The request may name several SessionIndex values; MatchesSession matches a session with any of them. A request may identify the principal with an EncryptedID instead of a NameID: it is decrypted with Key, if it is an RSA key, then with each of DecryptionKeys, and req.Request.NameID is set to the NameID it holds. An EncryptedID encrypted with AES-CBC is refused unless AcceptCBCEncryptedID is set: CBC does not authenticate the ciphertext, so a service provider could otherwise learn the NameID in another one's EncryptedID from how the IdP answers modified copies of it. The metadata publishes EncryptionCertificate (or Certificate) as the key to encrypt to; keep the previous key in DecryptionKeys while rotating it. A principal identified by a BaseID is refused unless AcceptLogoutRequestBaseID is set, in which case req.Request.BaseID holds it and the SessionInvalidator must interpret it; when the SessionProvider is a SessionParticipantTracker too (below), no session is ended for such a request and the answer is Responder, because the participants of the sessions a BaseID names cannot be found.
//
// sends a LogoutResponse, signed with the IdP's key (SHA-256 unless SignatureMethod says otherwise), to the service provider's SingleLogoutService, preferring the binding the request came with, and passes back the RelayState. Its status is Success, or Responder if the session could not be ended or the SessionProvider is not a SessionInvalidator.
//
// If the SessionProvider also implements SessionParticipantTracker, which records the service providers each session logged in to, ServeSLO sends a LogoutRequest to each of the session's other service providers before it answers, and IdentityProvider.StartLogout starts IdP-initiated logout of a session. Set EncryptLogoutNameID to send those requests an EncryptedID instead of a NameID, encrypted to each service provider's encryption certificate. A service provider whose metadata publishes none gets the NameID in the clear. Set LogoutStateKey too (32 random bytes, the same on every IdP instance) so that the cookie that tracks a logout through the browser is encrypted: without it, that cookie holds encrypted NameIDs, of which only a few fit.
//
// Without a SessionParticipantTracker, the IdP cannot contact the session's other service providers, yet answers a plain Success. SAML Core (§3.7.3.2) requires it to add the second-level status PartialLogout then; set ReportPartialLogoutWithoutTracker to do so. It is off by default, as a service provider might handle a second-level status poorly.
//
// With idpslo.BackChannel, the IdP sends LogoutRequests to the SOAP endpoints in the service providers' metadata. Its default client connects only to public addresses; a client given with idpslo.WithHTTPClient is used as it is (see Limiting where the service provider connects).
//
// # Support
//
// The SAML standard is huge and complex with many dark corners and strange, unused features. This package implements the most commonly used subset of these features required to provide a single sign on experience. The package supports at least the subset of SAML known as [interoperable SAML].
//
// This package supports the Web SSO profile. Message flows from the service provider to the IDP are supported using the HTTP Redirect binding and the HTTP POST binding, and with x/samlsp/artifact the HTTP Artifact binding. Message flows from the IDP to the service provider are supported via the HTTP POST binding and, on the service provider side, the HTTP Artifact binding (ParseResponse resolves the artifact with the IDP's ArtifactResolutionService over SOAP; in x/samlsp, only with samlsp.AcceptArtifactResponses, which lists the HTTP-Artifact ACS in the SP metadata).
//
//	The identity provider in this package answers with HTTP POST, or HTTP POST SimpleSign (below), and with x/samlidp/idpartifact the HTTP Artifact binding.
//
// The Single Logout profile is supported with the HTTP Redirect and HTTP POST bindings: SP initiated and IDP initiated logout on the service provider side (see Logging out), and SP initiated logout on the identity provider side (see Single logout).
//
// Both directions also support the HTTP POST SimpleSign binding ([sstc-saml-binding-simplesign-cs-01]), which posts the message like HTTP POST but signs it with a detached signature over the message XML, the RelayState and the signature algorithm, carried in the SigAlg and Signature form fields. The service provider accepts it at the ACS and for logout, and can send authentication requests and logout messages with it (samlsp.WithBinding(saml.HTTPPostSimpleSignBinding); samlsp.WithResponseBinding asks for SimpleSign responses). The identity provider accepts SimpleSign authentication requests and answers with SimpleSign when the service provider's ACS endpoint uses that binding.
//
// The package can produce signed SAML assertions, and can validate both signed and encrypted SAML assertions. As an identity provider it also encrypts the assertions it produces, both for SP-initiated and IdP-initiated (ServeIDPInitiated) logins, whenever the service provider's metadata publishes an encryption certificate (a KeyDescriptor with use="encryption", or one with no use). The algorithms are the strongest that the service provider's metadata lists for its encryption key, and default to RSA-OAEP-MGF1P with SHA-1 and AES-128-CBC for compatibility when it lists nothing newer; set IdentityProvider.AssertionEncrypter to choose others, for example xmlenc.OAEP_SHA256() with AES256GCM.
//
// # Not supported, on purpose
//
// Some parts of SAML are left out deliberately, not because no one has got to them yet:
//
//   - Enhanced Client or Proxy (ECP), with the reverse SOAP (PAOS) binding (saml-profiles §4.2). It serves clients other than browsers, which log in by relaying SOAP messages between the service provider and the IDP, and it needs the IDP to authenticate such clients by some means outside SAML. Few clients and deployments use it. Applications that need non-browser logins are better served by OAuth 2.0 or OpenID Connect.
//   - Name Identifier Management (ManageNameIDRequest, saml-core §3.6, saml-profiles §4.5), which changes or ends a persistent NameID that an IDP and a service provider share. It needs both sides to keep a durable mapping of identifiers. This package leaves that mapping, like users and sessions, to the application. Few deployments use the profile. The ManageNameIDService endpoints of metadata are parsed but nothing serves them.
//   - Responding to attribute queries, that is, acting as an attribute authority (saml-core §3.3.2.3, saml-profiles §6). The service provider can send an AttributeQuery (see Querying attributes from the IDP), but the identity provider does not answer one. Answering needs an attribute store and a release policy for each requester, which belong to the application. Most deployments send the attributes in the assertion instead, which the identity provider does.
//   - Other queries and requests: AssertionIDRequest (saml-core §3.3.1), which fetches an assertion by its ID, together with the URI binding (saml-bindings §3.7), which fetches one by URL; AuthnQuery (saml-core §3.3.2.2); and AuthzDecisionQuery (saml-core §3.3.2.4). An authority that answers them must keep the assertions it issued, or decide authorization for others, and almost no deployments use them. An AuthzDecisionStatement in an assertion is parsed and exposed, but this package neither makes nor evaluates one.
//   - Name Identifier Mapping (NameIDMappingRequest, saml-core §3.8, saml-profiles §7), which asks an IDP for the identifier another service provider knows a principal by. Like Name Identifier Management, it needs the IDP to keep identifiers for each service provider, which is left to the application.
//   - Holder-of-key confirmation (saml-profiles §3.1, and the separate Holder-of-Key Web Browser SSO profile). This package issues and accepts only bearer assertions. A holder-of-key assertion needs the service provider to see the client's TLS certificate, which a server behind a TLS-terminating proxy usually cannot do, and few IDPs issue them.
//   - Single logout over the HTTP Artifact binding (saml-profiles §4.4). Logout messages go over the HTTP Redirect, HTTP POST, HTTP POST SimpleSign and SOAP bindings. Artifacts carry only authentication Responses: an ArtifactResponse holds a Response, and resolving logout messages by artifact adds a back-channel round trip that SOAP logout already gives more simply.
//   - SOAP 1.2. The SAML SOAP binding is defined on SOAP 1.1 (saml-bindings §3.2), which is what this package sends and accepts. A SOAP 1.2 envelope is refused.
//
// # RelayState
//
// The RelayState parameter allows you to pass user state information across the authentication flow. The most common use for this is to allow a user to request a deep link into your site, be redirected through the SAML login flow, and upon successful completion, be directed to the originally requested link, rather than the root.
//
// Unfortunately, RelayState is less useful than it could be. Firstly, it is not authenticated, so anything you supply must be signed to avoid XSS or CSRF. Secondly, the SAML bindings limit it to 80 bytes (saml-bindings-2.0-os sections 3.4.3 and 3.5.3), which precludes signing. Many IDPs accept longer values, so the core package does not enforce the limit unless LimitRelayStateLength is set on the ServiceProvider or IdentityProvider; x/samlsp sets it. A RelayState received in a request is always returned unchanged.
//
// # Conformance notes
//
// [SAMLConformance] and the bindings list algorithms an implementation MUST support. This package deliberately departs from that list, and in one case from XML Signature, where an algorithm is weak or rarely used, or to keep working with existing peers:
//
//   - DSA-SHA1 signatures (SigAlg of the HTTP-Redirect and HTTP-POST-SimpleSign bindings). Required by: saml-bindings §3.4.4.1, SimpleSign §2.5. Status: Not supported: refused as an unsupported signature algorithm. Go's crypto/x509 no longer verifies DSA.
//
//   - HMAC-SHA1 XML signatures. Required by: saml-conformance §4.1. Status: Not supported: there is no shared-key configuration.
//
//   - Triple DES (tripledes-cbc) block encryption. Required by: saml-conformance §4.2. Status: Implemented, but not accepted for decryption unless the application calls xmlenc.RegisterDecrypter(xmlenc.TripleDES).
//
//   - RSA-v1.5 (rsa-1_5) key transport. Required by: saml-conformance §4.2. Status: Implemented (xmlenc.PKCS1v15()), but not accepted for decryption unless the application calls xmlenc.RegisterDecrypter(xmlenc.PKCS1v15()): it is open to Bleichenbacher padding-oracle attacks.
//
//   - ECDSA signatures in XML encoded as the concatenation of r and s. Required by: [XML Signature 1.1] §6.4.3. Status: Not conformant by default: accepted, but sent as ASN.1 DER unless ECDSASignatureEncoding is ECDSASignatureXMLDSig. See below.
//
// RSA-SHA1 signatures, AES-128/256 (CBC and GCM) and RSA-OAEP are supported; set ServiceProvider.RejectSHA1Signatures or IdentityProvider.RejectSHA1Signatures to refuse SHA-1 signatures.
//
// To limit algorithms and key sizes further, set AlgorithmPolicy on either, or use WithAlgorithmPolicy with x/samlsp and x/samlidp. For example, to refuse RSA keys smaller than 3072 bits:
//
//	sp.AlgorithmPolicy = &saml.AlgorithmPolicy{MinRSAKeySize: 3072}
//
// It applies to what is accepted and to what is sent. saml.CNSA1AlgorithmPolicy() allows only the algorithms of NSA's CNSA 1.0 suite; many identity providers sign with SHA-256 and are refused by it. The core package sets no limit by default, and x/samlsp and x/samlidp refuse RSA keys smaller than 2048 bits.
//
// When an algorithm is not configured, it is chosen for each peer from those that the policy allows and that the peer's metadata lists ([Metadata Profile for Algorithm Support]): its alg:SigningMethod and alg:DigestMethod extensions for signatures, and the EncryptionMethods of its encryption key, with the ds:DigestMethod and xenc11:MGF of RSA-OAEP if it names them. Of those, the strongest is used, rather than the one the peer lists first as §2.5 of the profile suggests: many peers list AES-CBC before AES-GCM. A peer that lists nothing of a kind, or nothing that the policy allows, gets the default if the policy allows it, and otherwise the strongest algorithm that the policy allows. Nothing is signed or encrypted with an algorithm that the policy does not allow.
//
// Your own metadata lists only the encryption algorithms that the policy allows, and names the digests of RSA-OAEP when the policy limits them, so that a peer that reads them encrypts with what you accept. It lists them from the strongest to the weakest, which is the order in which this package chooses them: AES-GCM before AES-CBC, longer keys and longer digests first (SHA-512, SHA-384, then SHA-256), and XML Encryption 1.1 RSA-OAEP before RSA-OAEP-MGF1P.
//
// # Experimental: ML-DSA signatures
//
// With Go 1.27 or later, signatures can be made and verified with ML-DSA (FIPS 204), the post-quantum algorithm that NSA's CNSA 2.0 suite requires. It is off unless you allow it:
//
//	policy := &saml.AlgorithmPolicy{MinRSAKeySize: 2048, AllowExperimentalMLDSA: true}
//
// Then use a *mldsa.PrivateKey and its certificate as the signing key. The identifiers come from an individual Internet-Draft, [draft-eastlake-rfc9231bis-xmlsec-uris-12], and may change; if they do, this package follows without supporting the old ones. Few other implementations support them yet. Prefer the HTTP-POST binding, since an ML-DSA-87 signature adds more than 6 KB to a redirect URL. An ML-DSA key cannot be used to encrypt, so service providers still need an RSA key for that. An identity provider with an ML-DSA key also needs LogoutStateKey for logouts that go through the browser. The sessions of the older package samlsp need an RSA or ECDSA key.
//
// # Experimental: ML-KEM encryption
//
// Assertions and NameIDs can be encrypted with ML-KEM (FIPS 203), and encrypted attributes decrypted, so that a message recorded today cannot be decrypted by a future quantum computer. It is off unless both sides allow it:
//
//	policy := &saml.AlgorithmPolicy{MinRSAKeySize: 2048, AllowExperimentalMLKEM: true}
//	key, err := mlkem.GenerateKey1024()
//	sp, err := samlsp.New(entityID, metadata,
//		samlsp.WithEncryptionKey(rsaKey, rsaCert), // for identity providers without ML-KEM
//		samlsp.WithExperimentalMLKEMKeys(key),
//		samlsp.WithAlgorithmPolicy(policy))
//
// The SP metadata then publishes the ML-KEM key beside the certificate, and an identity provider built with this package whose policy allows ML-KEM encrypts to it. Expect it to work only between two parties that use the same version of this package. The draft above names the algorithms but does not yet say how the content key is derived, so this package fills the gap itself: see xmlenc.MLKEM for the exact format. It will change to match the draft without supporting the old format, so upgrade both sides together. An identity provider that sets EncryptLogoutNameID must also set LogoutStateKey, as an ML-KEM-1024 ciphertext does not fit in its logout cookie.
//
// When no signature method is configured, it is the strongest of SHA-512, SHA-384 and SHA-256 that the policy allows and that the peer's metadata lists. For a peer whose metadata lists none, it is SHA-256, SHA-384 for a P-384 key and SHA-512 for a P-521 key. Set PublishAlgorithms to list the accepted signature algorithms in your own metadata; x/samlsp and x/samlidp do.
//
// ECDSA signatures in XML are sent as ASN.1 DER by default, which XML Signature does not allow: it requires the concatenation of r and s. The default is kept because DER is the only encoding that versions 0.6.5 and earlier, other users of goxmldsig, and ruby-saml verify. Implementations that follow XML Signature, such as libxmlsec and the one in Java, refuse it. To conform, set ServiceProvider.ECDSASignatureEncoding or IdentityProvider.ECDSASignatureEncoding to ECDSASignatureXMLDSig, or choose for each service provider with IdentityProvider.ECDSASignatureEncodingFor. Both encodings are always accepted. A later version may change the default. ECDSA signatures of the HTTP-Redirect and HTTP-POST-SimpleSign bindings, whose encoding the bindings do not specify, are sent as DER, as OpenSAML does, and accepted in either encoding.
//
// Time values are read leniently. [SAMLCore] §1.3.3 says they "MUST be expressed in UTC form, with no time zone component", which some implementations write with no zone designator and most with a trailing Z. Both are accepted, a time with no zone being read as UTC, and so is a time with a numeric offset, which is converted to UTC. Times are always written in UTC with Z.
//
// # References
//
// The SAML specification is a collection of PDFs (sadly):
//
//   - [SAMLCore] defines data types.
//
//   - [SAMLBindings] defines the details of the HTTP requests in play.
//
//   - [SAMLProfiles] describes data flows.
//
//   - [SAMLConformance] includes a support matrix for various parts of the protocol.
//
// [SAMLTest] is a free SAML identity provider and SCIM directory for testing SAML service providers.
//
// # AI Disclosure
//
// Since approximately November 1, 2026, AI tools have been used to generate code in this repository. All AI-generated code is reviewed personally by the maintainer, except for the code in tools/gosamldev.
//
// # Security Issues
//
// Please do not report security issues in the issue tracker. Instead, report them privately through GitHub: on the [Security tab], choose Report a vulnerability (or go straight to [the advisory form]). See [SECURITY.md] for details. If your issue is *not* a security issue, please use the issue tracker so other contributors can help.
//
// [gosaml.dev]: https://gosaml.dev
// [tools/gosamldev]: https://github.com/crewjam/saml/blob/main/tools/gosamldev
// [samltest.dev]: https://www.samltest.dev/
// [API]: https://www.samltest.dev/#api
// [code.dny.dev/ssrf]: https://pkg.go.dev/code.dny.dev/ssrf
// [package documentation]: https://pkg.go.dev/github.com/crewjam/saml/x/samlsp
// [interoperable SAML]: https://kantarainitiative.github.io/SAMLprofiles/saml2int.html
// [sstc-saml-binding-simplesign-cs-01]: https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-binding-simplesign-cs-01.pdf
// [SAMLConformance]: http://docs.oasis-open.org/security/saml/v2.0/saml-conformance-2.0-os.pdf
// [XML Signature 1.1]: https://www.w3.org/TR/xmldsig-core1/#sec-ECDSA
// [Metadata Profile for Algorithm Support]: https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-metadata-algsupport-v1.0-cs01.html
// [draft-eastlake-rfc9231bis-xmlsec-uris-12]: https://www.ietf.org/archive/id/draft-eastlake-rfc9231bis-xmlsec-uris-12.txt
// [SAMLCore]: http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
// [SAMLBindings]: http://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf
// [SAMLProfiles]: http://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf
// [SAMLTest]: https://www.samltest.dev/
// [Security tab]: https://github.com/crewjam/saml/security
// [the advisory form]: https://github.com/crewjam/saml/security/advisories/new
// [SECURITY.md]: https://github.com/crewjam/saml/blob/main/SECURITY.md
package saml
