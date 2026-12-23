package samlsp

import (
	"context"
	"errors"
)

// ErrNoIdentityProvider is returned by a method that needs the identity
// provider's metadata when the Config was made without a MetadataFunc and
// the call names no identity provider (see WithIdentityProvider). It is
// also returned when the identity provider that the call names is nil.
var ErrNoIdentityProvider = errors.New("samlsp: no identity provider: pass one to New, or to the call with WithIdentityProvider")

// IdentityProviderOption is the option that WithIdentityProvider returns.
// It is a MessageOption, so it applies to AuthnRequest, Send and Prepare
// (and so to the messages of x/samlsp/slo), a ResponseOption and a
// QueryOption.
type IdentityProviderOption struct{ idp MetadataFunc }

// WithIdentityProvider makes a single call use idp, rather than the
// MetadataFunc passed to New, for the identity provider's metadata. Use it
// when one SP serves several IdPs, such as one per tenant, and the
// application already knows which one a call is for:
//
//	msg, err := config.AuthnRequest(ctx, relayState,
//		samlsp.WithIdentityProvider(samlsp.StaticMetadata(tenant.IdPMetadata)))
//
// The call's methods see the IdP through its context (see
// IdentityProviderContext), so a custom Binding that the call uses gets it
// too. Pass the same IdP to ParseResponse as to AuthnRequest, with
// WithExpectedIssuer (Message.IdentityProvider), so that a Response from
// another of the SP's IdPs is refused (x/samlsp/pending.Login.ResponseOption
// includes it).
//
// Passing a nil idp differs from leaving the option out. The call does not
// fall back to the MetadataFunc passed to New: it fails with
// ErrNoIdentityProvider, so that a tenant that has no IdP is never logged
// in through the IdP of somebody else.
//
// IdPs named this way all encrypt to the SP's decryption keys
// (WithEncryptionKey), so AES-CBC must stay refused for them, as it is by
// default (see the Hardening section of the package documentation). For an
// IdP that cannot encrypt with AES-GCM, a ServiceProviderOption can give
// its calls a decryption key of their own, which no other IdP is given,
// and turn the check off:
//
//	samlsp.WithServiceProvider(func(sp *saml.ServiceProvider) {
//		sp.EncryptionKey, sp.EncryptionCertificate = tenant.Key, tenant.Certificate
//		sp.DecryptionKeys = nil
//		sp.RejectCBCEncryption = false
//	})
func WithIdentityProvider(idp MetadataFunc) IdentityProviderOption {
	return IdentityProviderOption{idp}
}

func (o IdentityProviderOption) applyAuthn(a *authnOptions)       { a.idp = &o }
func (o IdentityProviderOption) applyMessage(m *messageOptions)   { m.idp = &o }
func (o IdentityProviderOption) applyResponse(r *responseOptions) { r.idp = &o }
func (o IdentityProviderOption) applyQuery(q *queryOptions)       { q.idp = &o }

// optionContext returns the context for a call whose options recorded o.
// A nil o means that WithIdentityProvider was not among the options, and
// only then is ctx returned as it is.
func optionContext(ctx context.Context, o *IdentityProviderOption) context.Context {
	if o == nil {
		return ctx
	}
	return IdentityProviderContext(ctx, o.idp)
}

type identityProviderKey struct{}

// IdentityProviderContext returns a copy of ctx in which the Config
// methods called with it use idp, rather than the MetadataFunc passed to
// New, for the identity provider's metadata. It is what
// WithIdentityProvider does for one call; use it for calls that take no
// such option, such as Config.ServiceProvider and the methods of
// x/samlsp/slo that parse messages, or around a handler that serves one
// tenant, such as an artifact resolution service.
//
// A nil idp is treated as it is by WithIdentityProvider: those methods
// fail with ErrNoIdentityProvider, and use neither the MetadataFunc
// passed to New nor an identity provider that ctx named before.
func IdentityProviderContext(ctx context.Context, idp MetadataFunc) context.Context {
	return context.WithValue(ctx, identityProviderKey{}, idp)
}

// identityProviderFor returns the MetadataFunc that a call with ctx uses.
// The MetadataFunc passed to New is used only when ctx names none at all:
// it does not stand in for a nil one that ctx names.
func (c *Config) identityProviderFor(ctx context.Context) (MetadataFunc, error) {
	idp, named := ctx.Value(identityProviderKey{}).(MetadataFunc)
	if !named {
		idp = c.identityProvider
	}
	if idp == nil {
		return nil, ErrNoIdentityProvider
	}
	return idp, nil
}
