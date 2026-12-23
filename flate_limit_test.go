package saml

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

func deflateForTest(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.BestCompression)
	assert.NilError(t, err)
	_, err = w.Write(data)
	assert.NilError(t, err)
	assert.NilError(t, w.Close())
	return buf.Bytes()
}

// The limit applies to the bytes inflated, not to the size of the buffer
// they are read into: io.ReadAll grows its buffer past the limit well
// before the data does.
func TestSaferFlateReaderReadsMessageAtLimit(t *testing.T) {
	data := bytes.Repeat([]byte("a"), flateUncompressLimit)
	got, err := io.ReadAll(newSaferFlateReader(bytes.NewReader(deflateForTest(t, data))))
	assert.NilError(t, err)
	assert.Check(t, is.Len(got, flateUncompressLimit))
}

func TestSaferFlateReaderRejectsMessageOverLimit(t *testing.T) {
	data := bytes.Repeat([]byte("a"), flateUncompressLimit+1)
	_, err := io.ReadAll(newSaferFlateReader(bytes.NewReader(deflateForTest(t, data))))
	assert.Error(t, err, "flate: uncompress limit exceeded (65536 bytes)")
}

// A query of about 2 KB that inflates to 1 MiB of elements is refused when
// it is inflated, at every endpoint that reads the HTTP-Redirect binding,
// not after all of it has been parsed: parsing it allocated 300 MB before a
// signature was looked for.
func TestRedirectBindingRejectsHighlyCompressedMessage(t *testing.T) {
	message := []byte(`<LogoutRequest xmlns="urn:oasis:names:tc:SAML:2.0:protocol" ID="x" Version="2.0">`)
	message = append(message, bytes.Repeat([]byte(`<a/>x`), 209000)...) // just under 1 MiB
	message = append(message, `</LogoutRequest>`...)
	encoded := base64.StdEncoding.EncodeToString(deflateForTest(t, message))
	assert.Check(t, len(encoded) < 4096, "%d bytes", len(encoded))
	get := func(param string) *http.Request {
		return httptest.NewRequest(http.MethodGet, "https://example.com/saml/slo?"+url.Values{param: {encoded}}.Encode(), nil)
	}

	test := NewIdentityProviderTest(t, applyKey)
	sp, idp := &test.SP, &test.IDP
	for _, tt := range []struct {
		name string
		read func() error
	}{
		{"SP LogoutRequest", func() error {
			_, err := sp.ValidateLogoutRequest(get("SAMLRequest"))
			return err
		}},
		{"SP LogoutResponse", func() error {
			_, err := sp.ParseLogoutResponse(get("SAMLResponse"), []string{"x"})
			return err
		}},
		{"IdP AuthnRequest", func() error {
			_, err := NewIdpAuthnRequest(idp, get("SAMLRequest"))
			return err
		}},
		{"IdP LogoutRequest", func() error {
			_, err := NewIdpLogoutRequest(idp, get("SAMLRequest"))
			return err
		}},
		{"IdP LogoutResponse", func() error {
			_, err := idp.ValidateLogoutResponse(get("SAMLResponse"), sp.MetadataURL.String(), []string{"x"})
			return err
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.read()
			var invalid *InvalidResponseError
			if errors.As(err, &invalid) {
				err = invalid.PrivateErr
			}
			assert.ErrorContains(t, err, "flate: uncompress limit exceeded (65536 bytes)")
		})
	}
}
