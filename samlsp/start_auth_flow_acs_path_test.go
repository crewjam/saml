package samlsp

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// A request can reach RequireAccount with the ACS path although the
// application routes the ACS URL to Middleware: http.ServeMux routes by the
// escaped path and by method, and http.StripPrefix rewrites the path. Such a
// request is refused through OnError; it must not panic or start a login.
func TestRequireAccountRefusesRoutedRequestToACSPath(t *testing.T) {
	for name, tc := range map[string]struct {
		acsPattern string
		method     string
		target     string
	}{
		"escaped slash":            {acsPattern: "/saml2/", method: http.MethodGet, target: "/saml2%2Facs"},
		"escaped slash lower case": {acsPattern: "/saml2/", method: http.MethodGet, target: "/saml2%2facs"},
		"escaped slash POST":       {acsPattern: "/saml2/", method: http.MethodPost, target: "/saml2%2Facs"},
		"stripped prefix":          {acsPattern: "/saml2/", method: http.MethodGet, target: "/app/saml2/acs"},
		"other method":             {acsPattern: "POST /saml2/acs", method: http.MethodGet, target: "/saml2/acs"},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewMiddlewareTest(t)
			var onErrorErr error
			test.Middleware.OnError = func(w http.ResponseWriter, r *http.Request, err error) {
				onErrorErr = err
				DefaultOnError(w, r, err)
			}
			app := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				panic("not reached")
			})

			mux := http.NewServeMux()
			mux.Handle(tc.acsPattern, test.Middleware)
			mux.Handle("/app/", http.StripPrefix("/app", test.Middleware.RequireAccount(app)))
			mux.Handle("/", test.Middleware.RequireAccount(app))

			resp := httptest.NewRecorder()
			mux.ServeHTTP(resp, httptest.NewRequest(tc.method, tc.target, nil))
			assert.Check(t, is.Equal(http.StatusForbidden, resp.Code))
			assert.Check(t, is.ErrorIs(onErrorErr, errStartAuthFlowAtACS))
			assert.Check(t, is.Len(resp.Header()["Set-Cookie"], 0))
			assert.Check(t, is.Equal("", resp.Header().Get("Location")))
		})
	}
}
