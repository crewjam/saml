package samlsp

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/crewjam/saml"
)

// logoutSubjectCookiePrefix is the start of the name of the logout subject
// cookie.
//
// ServeSLO must know whom the browser's session belongs to before it lets a
// LogoutRequest end it (see browserSessionNamedBy). A session type that does
// not implement SessionWithNameID cannot say, so at login the Middleware
// itself leaves a cookie next to the session, sent only to the SLO endpoint,
// with hashes of the NameID and SessionIndexes of the assertion.
//
// The cookie is not signed. It decides only whether a LogoutRequest deletes
// the session of the browser that holds it, and whoever can change it can
// delete the session cookie as well.
const logoutSubjectCookiePrefix = "saml_logout_subject"

// logoutSubjectCookieMaxAge is the lifetime of the logout subject cookie
// when that of the session is not known. It should outlast the session:
// without the cookie, any LogoutRequest ends the session.
const logoutSubjectCookieMaxAge = 30 * 24 * time.Hour

// maxLogoutSubjectIndexes bounds the size of the cookie. An assertion has
// one SessionIndex in practice; the session of one with more than this many
// is matched by its NameID alone.
const maxLogoutSubjectIndexes = 16

// logoutSubjectHash returns the form in which the cookie holds a value.
func logoutSubjectHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// logoutSubjectCookie returns the logout subject cookie, without a value.
func (m *Middleware) logoutSubjectCookie(r *http.Request) *http.Cookie {
	cookie := &http.Cookie{ //nolint:gosec // G124: Secure and SameSite=None are set below when served over https
		Name:     logoutSubjectCookiePrefix,
		Path:     m.ServiceProvider.SloURL.Path,
		MaxAge:   int(logoutSubjectCookieMaxAge.Seconds()),
		HttpOnly: true,
	}
	if provider, ok := m.Session.(CookieSessionProvider); ok {
		cookie.Name += "_" + provider.Name
		if provider.MaxAge > 0 {
			cookie.MaxAge = int(provider.MaxAge.Seconds())
		}
	}
	if m.ServiceProvider.SloURL.Scheme == "https" || r.TLS != nil {
		// The cookie must come with every request that the session cookie
		// comes with, and the SameSite of that one is not known. Otherwise
		// a cross-site POST could bring the session without it.
		cookie.Secure = true
		cookie.SameSite = http.SameSiteNoneMode
	}
	return cookie
}

// setLogoutSubject records whom the session just made from assertion belongs
// to, unless its type can say so itself.
func (m *Middleware) setLogoutSubject(w http.ResponseWriter, r *http.Request, assertion *saml.Assertion) {
	if m.ServiceProvider.SloURL.Path == "" {
		return
	}
	if provider, ok := m.Session.(CookieSessionProvider); ok {
		if _, ok := provider.Codec.(JWTSessionCodec); ok {
			return // JWTSessionClaims implements SessionWithNameID
		}
	}
	var nameID string
	if assertion.Subject != nil && assertion.Subject.NameID != nil {
		nameID = assertion.Subject.NameID.Value
	}
	values := []string{logoutSubjectHash(nameID)}
	for _, statement := range assertion.AuthnStatements {
		if statement.SessionIndex != "" {
			values = append(values, logoutSubjectHash(statement.SessionIndex))
		}
	}
	if len(values) > 1+maxLogoutSubjectIndexes {
		values = values[:1]
	}
	cookie := m.logoutSubjectCookie(r) //nolint:gosec // G124: as in logoutSubjectCookie
	cookie.Value = strings.Join(values, ".")
	http.SetCookie(w, cookie)
}

// clearLogoutSubject deletes the logout subject cookie, if the browser sent
// one.
func (m *Middleware) clearLogoutSubject(w http.ResponseWriter, r *http.Request) {
	cookie := m.logoutSubjectCookie(r) //nolint:gosec // G124: as in logoutSubjectCookie
	if _, err := r.Cookie(cookie.Name); err != nil {
		return
	}
	cookie.MaxAge = -1
	http.SetCookie(w, cookie)
}

// logoutSubjectNamedBy reports whether req names the session described by
// the logout subject cookie of r, by the rules given for
// browserSessionNamedBy. known is false if r has no such cookie.
func (m *Middleware) logoutSubjectNamedBy(r *http.Request, req *saml.LogoutRequest) (named, known bool) {
	cookie, err := r.Cookie(m.logoutSubjectCookie(r).Name)
	if err != nil || cookie.Value == "" {
		return false, false
	}
	values := strings.Split(cookie.Value, ".")
	if req.NameID == nil || values[0] != logoutSubjectHash(req.NameID.Value) {
		return false, true
	}
	requested, held := req.AllSessionIndexes(), values[1:]
	if len(requested) == 0 || len(held) == 0 {
		return true, true
	}
	return slices.ContainsFunc(requested, func(index saml.SessionIndex) bool {
		return slices.Contains(held, logoutSubjectHash(index.Value))
	}), true
}
