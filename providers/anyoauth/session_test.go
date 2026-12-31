package anyoauth_test

import (
	"testing"

	"github.com/markbates/goth"
	"github.com/markbates/goth/providers/anyoauth"
	"github.com/stretchr/testify/assert"
)

func Test_Implements_Session(t *testing.T) {
	t.Parallel()
	a := assert.New(t)
	s := &anyoauth.Session{}

	a.Implements((*goth.Session)(nil), s)
}

func Test_GetAuthURL(t *testing.T) {
	t.Parallel()
	a := assert.New(t)
	s := &anyoauth.Session{}

	_, err := s.GetAuthURL()
	a.Error(err)

	s.AuthURL = "/foo"

	url, err := s.GetAuthURL()
	a.NoError(err)
	a.Equal("/foo", url)
}

func Test_ToJSON(t *testing.T) {
	t.Parallel()
	a := assert.New(t)
	s := &anyoauth.Session{}

	data := s.Marshal()
	a.Equal(`{"AuthURL":"","CodeVerifier":"","AccessToken":"","RefreshToken":"","ExpiresAt":"0001-01-01T00:00:00Z"}`, data)
}

func Test_String(t *testing.T) {
	t.Parallel()
	a := assert.New(t)
	s := &anyoauth.Session{}

	a.Equal(s.Marshal(), s.String())
}

func Test_SessionRoundTrip(t *testing.T) {
	t.Parallel()
	a := assert.New(t)

	p := anyoauth.New("client-key", "client-secret", "/foo")
	original := &anyoauth.Session{
		AuthURL:      "https://api.anyoauth.com/authorize?state=abc",
		CodeVerifier: "verifier-value",
		AccessToken:  "access-token",
		RefreshToken: "",
	}
	unmarshaled, err := p.UnmarshalSession(original.Marshal())
	a.NoError(err)
	a.Equal(original, unmarshaled)
}
