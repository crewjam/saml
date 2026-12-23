// Package slo adds SAML single logout (saml-profiles §4.4) to a service
// provider made with github.com/crewjam/saml/x/samlsp.
//
// Configure the SP's single logout service with Endpoint when making the
// Config, then use a Service:
//
//	config, err := samlsp.New(entityID, idp, samlsp.WithSigningKey(key, cert),
//		slo.Endpoint("https://sp.example.com/saml/slo"))
//	logout, err := slo.New(config)
//	http.HandleFunc(logout.Path(), sloHandler)
//
// Logout started by the SP sends the browser to the IdP with Request, and
// verifies the IdP's answer with ParseResponse. Logout started by the IdP
// arrives as a request that ParseRequest verifies and Response answers.
// The IdP's requests and responses both arrive at the SLO URL; IsRequest
// and IsResponse tell them apart.
// With BackChannel, the IdP and the SP can also exchange logout messages
// directly, server to server (SendRequest, and SOAP requests to
// ParseRequest).
//
// Logout messages are signed with the key of samlsp.WithSigningKey, which
// Endpoint requires: the single logout profile requires signatures with
// the browser bindings (saml-profiles §4.4.4.1), and many IdPs enforce it.
package slo

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/beevik/etree"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/internal/timelimit"
	"github.com/crewjam/saml/x/samlsp"
)

// ErrNoRequestID is returned by ParseResponse when it is given no request
// ID.
var ErrNoRequestID = errors.New("slo: no request ID to match InResponseTo against")

// ErrPartialLogout is matched by the error ParseResponse and SendRequest
// return, with the response, when the IdP answers with the status
// saml.StatusSuccess and the second-level status saml.StatusPartialLogout:
// it ended the user's session, but could not log them out of every other
// SP (saml-core §3.7.3.2). The user is logged out of this SP, and the
// application may tell them that other sessions may remain.
var ErrPartialLogout = errors.New("slo: the identity provider could not log the user out of every service provider")

// errNoKey refuses to send a logout message unsigned.
var errNoKey = errors.New("slo: logout messages need an RSA or ECDSA key (see samlsp.WithSigningKey) to sign them, as the single logout profile requires (saml-profiles §4.4.4.1)")

// logoutResponseReplayPrefix keeps the replay keys of LogoutResponses
// apart from those of other messages.
const logoutResponseReplayPrefix = "LogoutResponse:"

// EndpointOption configures Endpoint.
type EndpointOption func(*endpointOptions)

type endpointOptions struct {
	backChannel   bool
	encryptNameID bool
	acceptBaseID  bool
}

// BackChannel enables single logout with the SAML SOAP binding, in which
// the IdP and the SP exchange LogoutRequests and LogoutResponses directly,
// server to server, without the user's browser (saml-profiles §4.4). The SP
// metadata then advertises a SOAP SingleLogoutService, ParseRequest
// accepts SOAP LogoutRequests, and SendRequest can be used.
//
// Enable it only if the application can end a user's sessions on the
// server, by NameID and SessionIndex: a SOAP LogoutRequest comes without
// the browser, so deleting a session cookie does not end anything. It
// signs the SOAP messages with the key of samlsp.WithSigningKey.
var BackChannel EndpointOption = func(o *endpointOptions) { o.backChannel = true }

// EncryptNameID makes Request and SendRequest identify the user with an
// EncryptedID, encrypted to the IdP's encryption certificate, instead of a
// NameID, so that the browser carrying the request does not see it
// (saml-core §3.7.1). Some IdPs require it. Sending a request fails if the
// IdP metadata has no encryption certificate.
var EncryptNameID EndpointOption = func(o *endpointOptions) { o.encryptNameID = true }

// AcceptBaseID makes ParseRequest accept a LogoutRequest that identifies
// the user with a saml:BaseID instead of a NameID (saml-core §2.2.3),
// given as Request.BaseID. Without it, such requests are refused.
var AcceptBaseID EndpointOption = func(o *endpointOptions) { o.acceptBaseID = true }

// Endpoint configures the SP's single logout service at location, an
// absolute URL, for samlsp.New: the SP metadata advertises it with the
// HTTP-Redirect and HTTP-POST bindings (and SOAP with BackChannel). Serve
// the handler that calls ParseRequest and ParseResponse at Service.Path.
//
// It needs samlsp.WithSigningKey with an RSA or ECDSA key: the single logout
// profile requires the LogoutRequests and LogoutResponses sent with the
// browser bindings to be signed (saml-profiles §4.4.4.1), so samlsp.New
// refuses a Config without one.
func Endpoint(location string, opts ...EndpointOption) samlsp.Option {
	var o endpointOptions
	for _, opt := range opts {
		opt(&o)
	}
	u, err := url.Parse(location)
	if err == nil && (!u.IsAbs() || u.Host == "") {
		err = fmt.Errorf("slo: the SLO URL must be an absolute URL, not %q", location)
	}
	if err != nil {
		return samlsp.WithCheck(func(*saml.ServiceProvider) error { return err })
	}
	return samlsp.Options(
		samlsp.WithServiceProvider(func(sp *saml.ServiceProvider) {
			sp.SloURL = *u
			sp.LogoutBindings = []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding}
			if o.backChannel {
				sp.LogoutBindings = append(sp.LogoutBindings, saml.SOAPBinding)
			}
			sp.EncryptLogoutNameID = o.encryptNameID
			sp.AcceptLogoutRequestBaseID = o.acceptBaseID
		}),
		samlsp.WithCheck(func(sp *saml.ServiceProvider) error {
			if sp.LogoutSignatureMethod == "" {
				return errNoKey
			}
			return nil
		}),
	)
}

// Service sends and receives single logout messages for a Config.
type Service struct {
	config *samlsp.Config
}

// New returns a Service for config, which must have been made with
// Endpoint.
func New(config *samlsp.Config) (*Service, error) {
	if md := config.Metadata(context.Background()); len(md.SPSSODescriptors) == 0 ||
		len(md.SPSSODescriptors[0].SingleLogoutServices) == 0 {
		return nil, errors.New("slo: the Config has no single logout service; make it with slo.Endpoint")
	}
	return &Service{config: config}, nil
}

// URL returns the URL of the SP's single logout service.
func (s *Service) URL() string {
	return s.config.Metadata(context.Background()).SPSSODescriptors[0].SingleLogoutServices[0].Location
}

// Path returns the path of URL, to serve the SLO handler at, so that it
// cannot drift from the URL in the SP metadata:
//
//	http.HandleFunc(logout.Path(), slo)
func (s *Service) Path() string {
	u, err := url.Parse(s.URL())
	if err != nil {
		return "" // Endpoint has checked the URL
	}
	if p := u.EscapedPath(); p != "" {
		return p
	}
	return "/"
}

// backChannel reports whether sp offers the SOAP binding.
func backChannel(sp *saml.ServiceProvider) bool {
	return slices.Contains(sp.LogoutBindings, saml.SOAPBinding)
}

// WithSessionIndex names the user's sessions at the IdP that a
// LogoutRequest ends. Pass samlsp.Assertion.SessionIndexes. Without it, the
// request asks the IdP to end all of the user's sessions. Some IdPs require
// it.
func WithSessionIndex(indexes ...string) samlsp.MessageOption {
	return samlsp.WithModify(func(req *saml.LogoutRequest) error {
		saml.WithSessionIndexes(indexes...)(req)
		return nil
	})
}

// WithReason says why the user is being logged out, in a LogoutRequest:
// saml.LogoutReasonUser when the user asked, saml.LogoutReasonAdmin when an
// administrator did, or a URI agreed with the IdP.
func WithReason(reason string) samlsp.MessageOption {
	return samlsp.WithModify(func(req *saml.LogoutRequest) error {
		req.Reason = reason
		return nil
	})
}

// WithNotOnOrAfter sets the time after which the IdP must not act on a
// LogoutRequest (saml-core §3.7.1).
func WithNotOnOrAfter(t time.Time) samlsp.MessageOption {
	return samlsp.WithModify(func(req *saml.LogoutRequest) error {
		t := t.UTC()
		req.NotOnOrAfter = &t
		return nil
	})
}

// WithStatus sets the status of a LogoutResponse. The default is
// saml.StatusSuccess. For example, answer with saml.StatusSuccess and the
// second-level status saml.StatusPartialLogout if the SP could not end
// every session that the request names.
func WithStatus(status saml.Status) samlsp.MessageOption {
	return samlsp.WithModify(func(resp *saml.LogoutResponse) error {
		resp.Status = status
		return nil
	})
}

// unsigned clears the signature methods of sp, a ServiceProvider of a
// single call, so that package saml makes messages unsigned: Send signs
// them as their binding requires. It returns errNoKey if sp, as the
// call's ServiceProviderOptions left it, cannot sign them.
func unsigned(sp *saml.ServiceProvider) error {
	if sp.LogoutSignatureMethod == "" {
		return errNoKey
	}
	sp.SignatureMethod = ""
	sp.LogoutSignatureMethod = ""
	return nil
}

// Request returns a LogoutRequest that starts single logout at the IdP for
// the user identified by nameID, the samlsp.Assertion.NameID of the user's
// login. Send it with Message.Write, and keep Message.ID to pass to
// ParseResponse when the IdP replies (package
// github.com/crewjam/saml/x/samlsp/slo/pendinglogout keeps it in a cookie
// for you). opts are WithSessionIndex, WithReason,
// WithNotOnOrAfter and the samlsp.MessageOptions, such as
// samlsp.WithBinding.
//
// End the local session first, so that the user is logged out of this SP
// even if the IdP never replies. If the IdP does not support single
// logout, Request returns an error matching samlsp.ErrNoEndpoint. It
// returns an error if nameID's value is empty: a LogoutRequest must name
// the user (saml-core §3.7.1).
//
// The request is signed with the key of samlsp.WithSigningKey.
func (s *Service) Request(ctx context.Context, nameID saml.NameID, relayState string, opts ...samlsp.MessageOption) (*samlsp.Message, error) {
	if nameID.Value == "" {
		return nil, errors.New("slo: the NameID is empty")
	}
	return s.config.Send(ctx, samlsp.OutgoingMessage{
		Service:    samlsp.SingleLogoutService,
		Param:      "SAMLRequest",
		RelayState: relayState,
		Sign:       true,
		Build: func(sp *saml.ServiceProvider, destination string, modify func(any) error) (*etree.Element, error) {
			if err := unsigned(sp); err != nil {
				return nil, err
			}
			var modifyErr error
			req, err := sp.MakeLogoutRequest(destination, nameID.Value,
				// Name the user exactly as the IdP did (saml-core §3.7.1).
				func(req *saml.LogoutRequest) {
					id := nameID
					req.NameID = &id
				},
				func(req *saml.LogoutRequest) { modifyErr = modify(req) })
			if err != nil {
				return nil, err
			}
			if modifyErr != nil {
				return nil, modifyErr
			}
			return req.Element(), nil
		},
	}, opts...)
}

// Request is a verified logout request from the identity provider, asking
// this SP to end the user's sessions.
type Request struct {
	// ID is the ID of the request. Response answers it.
	ID string

	// Issuer is the entity ID of the IdP that sent the request: the
	// EntityID of the metadata it was verified with. An SP that trusts
	// several IdPs must look up the sessions to end by Issuer and NameID
	// together: a NameID is unique only within the IdP that issued it
	// (saml-core §2.2.2), and one IdP must not end the sessions of
	// another's users.
	Issuer string

	// NameID identifies the user whose sessions to end. It is the zero
	// NameID when the request identifies the user with BaseID instead.
	NameID saml.NameID

	// BaseID identifies the user instead of NameID, with AcceptBaseID; its
	// meaning depends on its xsi:type, and the sessions to end are those of
	// the user it names for Issuer, as samlsp.Assertion.BaseID named them at
	// login. It is nil otherwise.
	BaseID *etree.Element

	// SessionIndexes, if not empty, name the sessions to end. If it is
	// empty, end all of the user's sessions.
	SessionIndexes []string

	// RelayState is the RelayState that came with the request. Response
	// sends it back.
	RelayState string

	// Binding is the binding the request came with: saml.HTTPRedirectBinding,
	// HTTPPostBinding, HTTPPostSimpleSignBinding or, with BackChannel,
	// SOAPBinding, which Response answers with SOAP too.
	Binding string

	// Raw is the request as package saml returned it.
	Raw *saml.LogoutRequest

	// spEntityID is the entity ID of this SP, which an omitted
	// SPNameQualifier stands for.
	spEntityID string
}

// Matches reports whether a session of the user nameID of the IdP issuer,
// with sessionIndexes (as samlsp.Assertion gave them at login), is one the
// request names: issuer must be the request's Issuer, nameID must be the
// request's NameID, and if the request names SessionIndexes, one of
// sessionIndexes must be among them.
//
// Two NameIDs are the same if their values, Formats, NameQualifiers and
// SPNameQualifiers are (saml-core §2.2.2, §8.3), where an omitted value
// stands for its default: an omitted Format for
// urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified, an omitted
// NameQualifier for the IdP, issuer, and an omitted SPNameQualifier for
// this SP, whose entity ID ParseRequest records (in a Request made
// otherwise, an omitted SPNameQualifier matches only an omitted one). So
// a NameID that one side qualified with the IdP's entity ID matches one
// the other side left unqualified, but a value issued in another
// namespace, such as for an affiliation (samlsp.WithSPNameQualifier), or
// in another format, does not match.
//
// Use it before ending the session of the browser that delivered the
// request. Anyone can make a browser deliver one: a user who starts a
// logout of their own account at the IdP can stop at the redirect to the
// SP and send the victim's browser there instead, within the request's
// lifetime. Ending the browser's own session unconditionally would then
// log the victim out.
func (req *Request) Matches(issuer string, nameID saml.NameID, sessionIndexes []string) bool {
	if req.Issuer == "" || issuer != req.Issuer || req.NameID.Value == "" || nameID.Value != req.NameID.Value {
		return false
	}
	orDefault := func(v, def string) string {
		if v == "" {
			return def
		}
		return v
	}
	unspecified := string(saml.UnspecifiedNameIDFormat)
	if orDefault(nameID.Format, unspecified) != orDefault(req.NameID.Format, unspecified) ||
		orDefault(nameID.NameQualifier, issuer) != orDefault(req.NameID.NameQualifier, issuer) ||
		orDefault(nameID.SPNameQualifier, req.spEntityID) != orDefault(req.NameID.SPNameQualifier, req.spEntityID) {
		return false
	}
	if len(req.SessionIndexes) == 0 {
		return true
	}
	for _, index := range req.SessionIndexes {
		if slices.Contains(sessionIndexes, index) {
			return true
		}
	}
	return false
}

// IsRequest reports whether r, sent to the SLO URL, carries a
// LogoutRequest from the IdP, for ParseRequest: one sent through the
// browser (a SAMLRequest parameter) or with the SOAP binding.
func IsRequest(r *http.Request) bool {
	return saml.IsSOAPRequest(r) || formValue(r, "SAMLRequest") != ""
}

// IsResponse reports whether r, sent to the SLO URL, carries a
// LogoutResponse from the IdP (a SAMLResponse parameter), for
// ParseResponse.
func IsResponse(r *http.Request) bool {
	return !saml.IsSOAPRequest(r) && formValue(r, "SAMLResponse") != ""
}

// formValue returns the parameter name of r, from the urlencoded body of
// a POST (HTTP-POST bindings) or else from the query (HTTP-Redirect), as
// package saml reads it. Unlike r.FormValue, it does not read a multipart
// body, whose files could be spooled to disk: r.ParseForm reads only an
// urlencoded body, of at most 10 MB. A form it cannot read has no value.
func formValue(r *http.Request, name string) string {
	if err := r.ParseForm(); err != nil {
		return ""
	}
	return r.Form.Get(name)
}

// WriteRequestError answers a LogoutRequest that ParseRequest refused: with
// a SOAP fault for one sent with the SOAP binding, as the binding
// requires, and with 400 Bad Request otherwise. The answer does not say
// what was wrong.
func WriteRequestError(w http.ResponseWriter, r *http.Request) {
	if saml.IsSOAPRequest(r) {
		_ = saml.WriteSOAPFault(w, "invalid logout request")
		return
	}
	http.Error(w, "invalid logout request", http.StatusBadRequest)
}

// ParseRequest verifies a LogoutRequest that the identity provider sent to
// the SLO URL: through the browser, with the HTTP-Redirect, HTTP-POST or
// HTTP-POST-SimpleSign binding, or, with BackChannel, directly with the
// SOAP binding. A SOAP LogoutRequest must be signed by the IdP.
//
// The caller then ends the sessions that the request names and answers
// with Response, or, if the request is refused, with WriteRequestError.
// It ends the session of the browser that delivered the request only if
// the request names it (see Request.Matches): anyone can make a browser
// deliver a valid request for another user.
func (s *Service) ParseRequest(ctx context.Context, r *http.Request, opts ...samlsp.ServiceProviderOption) (*Request, error) {
	sp, err := s.config.ServiceProvider(ctx, opts...)
	if err != nil {
		return nil, err
	}
	var req *saml.LogoutRequest
	out := &Request{}
	if saml.IsSOAPRequest(r) {
		if !backChannel(sp) {
			return nil, errors.New("slo: a SOAP LogoutRequest was received, but BackChannel is not enabled")
		}
		if req, err = sp.ValidateSOAPLogoutRequest(r.WithContext(ctx)); err != nil {
			return nil, err
		}
		out.Binding = saml.SOAPBinding
	} else {
		// Parse the form here: r.WithContext makes a copy, and a body the
		// copy parsed could not be read again for RelayState.
		if err := r.ParseForm(); err != nil {
			return nil, err
		}
		if req, err = sp.ValidateLogoutRequest(r.WithContext(ctx)); err != nil {
			return nil, err
		}
		out.RelayState = r.Form.Get("RelayState")
		switch {
		case r.URL.Query().Get("SAMLRequest") != "":
			out.Binding = saml.HTTPRedirectBinding
		case r.PostForm.Has("SigAlg") || r.PostForm.Has("Signature"):
			out.Binding = saml.HTTPPostSimpleSignBinding
		default:
			out.Binding = saml.HTTPPostBinding
		}
	}
	out.ID = req.ID
	out.Issuer = sp.IDPMetadata.EntityID
	out.spEntityID = sp.EntityID
	out.Raw = req
	if req.NameID != nil {
		out.NameID = *req.NameID
	}
	out.BaseID = req.BaseID
	for _, si := range req.AllSessionIndexes() {
		out.SessionIndexes = append(out.SessionIndexes, si.Value)
	}
	return out, nil
}

// successStatus is the status of a LogoutResponse by default.
func successStatus() saml.Status {
	return saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}}
}

// Response returns the response to req, to send the browser back to the
// identity provider with by calling Message.Write. Its status is success
// unless WithStatus says otherwise. It carries req.RelayState, unchanged.
// It is sent to the ResponseLocation of the IdP's SingleLogoutService for
// the binding, or to its Location if it has none (saml-metadata §2.2.2),
// and is signed with the key of samlsp.WithSigningKey.
//
// A request that came with the SOAP binding is answered with SOAP: the
// Message writes a signed LogoutResponse as the reply to the IdP's HTTP
// request, and the binding options are ignored.
//
// If the IdP lists no endpoint for the response, Response returns an error
// matching samlsp.ErrNoEndpoint.
func (s *Service) Response(ctx context.Context, req *Request, opts ...samlsp.MessageOption) (*samlsp.Message, error) {
	if req.Binding == saml.SOAPBinding {
		sp, modify, err := s.config.Prepare(ctx, opts...)
		if err != nil {
			return nil, err
		}
		// Sign SOAP with the configured method, which package saml takes
		// from SignatureMethod.
		sp.SignatureMethod = sp.LogoutSignatureMethod
		resp, err := sp.MakeSOAPLogoutResponse(req.ID, successStatus())
		if err != nil {
			return nil, err
		}
		// Sign after the options have changed it.
		resp.Signature = nil
		if err := modify(resp); err != nil {
			return nil, err
		}
		if err := sp.SignLogoutResponse(resp); err != nil {
			return nil, err
		}
		return samlsp.NewMessage(resp.ID, saml.SOAPBinding, func(w http.ResponseWriter) {
			_ = saml.WriteSOAPLogoutResponse(w, resp)
		}), nil
	}
	return s.config.Send(ctx, samlsp.OutgoingMessage{
		Service:    samlsp.SingleLogoutService,
		Param:      "SAMLResponse",
		RelayState: req.RelayState,
		Sign:       true,
		Build: func(sp *saml.ServiceProvider, destination string, modify func(any) error) (*etree.Element, error) {
			if err := unsigned(sp); err != nil {
				return nil, err
			}
			resp, err := sp.MakeLogoutResponseWithStatus(destination, req.ID, successStatus())
			if err != nil {
				return nil, err
			}
			if err := modify(resp); err != nil {
				return nil, err
			}
			return resp.Element(), nil
		},
	}, opts...)
}

// ParseResponse verifies the identity provider's response to a
// LogoutRequest sent by Request. requestIDs are the Message.IDs of the
// logout requests that are still pending; the response must answer one of
// them. Each response is accepted only once (see samlsp.WithReplayState),
// but the application should still remove the request it answers, its
// InResponseTo, from those pending (see pendinglogout.Tracker.Forget).
//
// It returns an error matching saml.ErrBadStatus if the IdP could not log
// the user out, and the response with an error matching ErrPartialLogout
// if the IdP logged the user out of only some of their SPs.
func (s *Service) ParseResponse(ctx context.Context, r *http.Request, requestIDs ...string) (*saml.LogoutResponse, error) {
	if len(requestIDs) == 0 {
		return nil, ErrNoRequestID
	}
	sp, err := s.config.ServiceProvider(ctx)
	if err != nil {
		return nil, err
	}
	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	// A response whose status is not Success comes back with an error
	// matching saml.ErrBadStatus, once its InResponseTo has matched: it
	// is recorded, like any other, before that error is returned.
	resp, statusErr := sp.ParseLogoutResponse(r.WithContext(ctx), requestIDs)
	if resp == nil {
		return nil, statusErr
	}
	if resp.ID == "" {
		return nil, errors.New("slo: the logout response has no ID")
	}
	if sp.ReplayCache != nil {
		expiresAt := resp.IssueInstant.Add(timelimit.SPIssueDelay(sp))
		if err := sp.ReplayCache.Consume(logoutResponseReplayPrefix+resp.ID, expiresAt); err != nil {
			return nil, fmt.Errorf("slo: logout response %q: %w", resp.ID, err)
		}
		// ParseLogoutResponse checked the IssueInstant against a time it
		// read earlier, and the record of a response may be dropped once
		// its expiry has passed: had it passed in between, a replay would
		// not be found.
		if now(sp).After(expiresAt) {
			return nil, fmt.Errorf("slo: logout response %q expired at %s, before it could be recorded as used: %w", resp.ID, expiresAt.UTC().Format(time.RFC3339Nano), saml.ErrExpired)
		}
	}
	if statusErr != nil {
		return nil, statusErr
	}
	return resp, partialLogout(resp)
}

// now returns the current time by the clock of sp or, if it has none, from
// saml.TimeNow, as package saml does.
func now(sp *saml.ServiceProvider) time.Time {
	if sp.Clock != nil {
		return sp.Clock.Now().UTC()
	}
	return saml.TimeNow() //nolint:staticcheck // package saml's fallback when no Clock is set
}

// partialLogout returns an error matching ErrPartialLogout if resp, a
// LogoutResponse whose status is success, has the second-level status
// saml.StatusPartialLogout.
func partialLogout(resp *saml.LogoutResponse) error {
	if second := resp.Status.StatusCode.StatusCode; second != nil && second.Value == saml.StatusPartialLogout {
		return fmt.Errorf("slo: logout response %q: %w", resp.ID, ErrPartialLogout)
	}
	return nil
}

// SendRequest asks the identity provider to end the sessions of the user
// identified by nameID, with a signed LogoutRequest sent directly to it
// with the SOAP binding, without the browser: for example, when an
// administrator logs a user out. It needs BackChannel, and returns the
// IdP's verified LogoutResponse. opts are WithSessionIndex, WithReason,
// WithNotOnOrAfter and samlsp.ServiceProviderOptions.
//
// It returns an error matching samlsp.ErrNoEndpoint if the IdP has no SOAP
// SingleLogoutService, one matching saml.ErrBadStatus if the IdP could not
// end the sessions, and the response with one matching ErrPartialLogout
// if it ended them only in part. The request is sent with the HTTP client of
// samlsp.WithHTTPClient, to an https endpoint only.
func (s *Service) SendRequest(ctx context.Context, nameID saml.NameID, opts ...samlsp.MessageOption) (*saml.LogoutResponse, error) {
	sp, modify, err := s.config.Prepare(ctx, opts...)
	if err != nil {
		return nil, err
	}
	if !backChannel(sp) {
		return nil, errors.New("slo: SendRequest needs BackChannel")
	}
	sp.SignatureMethod = sp.LogoutSignatureMethod
	var modifyErr error
	req, err := sp.MakeSOAPLogoutRequest(nameID, func(req *saml.LogoutRequest) { modifyErr = modify(req) })
	if errors.Is(err, saml.ErrNoSOAPSingleLogoutService) {
		return nil, fmt.Errorf("%w %s", samlsp.ErrNoEndpoint, saml.SOAPBinding)
	}
	if err != nil {
		return nil, err
	}
	if modifyErr != nil {
		return nil, modifyErr
	}
	resp, err := sp.SendSOAPLogoutRequest(ctx, req)
	if err != nil {
		return resp, err
	}
	return resp, partialLogout(resp)
}
