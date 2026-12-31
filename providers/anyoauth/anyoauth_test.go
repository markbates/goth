package anyoauth_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/markbates/goth"
	"github.com/markbates/goth/providers/anyoauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_New(t *testing.T) {
	t.Parallel()
	a := assert.New(t)

	p := anyoauth.New("client-key", "client-secret", "/foo")
	a.Equal("client-key", p.ClientKey)
	a.Equal("client-secret", p.Secret)
	a.Equal("/foo", p.CallbackURL)
	a.Equal("anyoauth", p.Name())
}

func Test_NewProviderSelection(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		provider []string
		want     string
	}{
		{name: "default is google", want: "google"},
		{name: "explicit google", provider: []string{"google"}, want: "google"},
		{name: "github", provider: []string{"github"}, want: "github"},
		{name: "email", provider: []string{"email"}, want: "email"},
		{name: "empty falls back to google", provider: []string{""}, want: "google"},
		{name: "unsupported falls back to google", provider: []string{"facebook"}, want: "google"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a := assert.New(t)

			p := anyoauth.New("client-key", "client-secret", "/foo", tt.provider...)
			session, err := p.BeginAuth("test_state")
			a.NoError(err)

			authURL, err := session.GetAuthURL()
			a.NoError(err)
			parsed, err := url.Parse(authURL)
			a.NoError(err)
			a.Equal(tt.want, parsed.Query().Get("provider"))
		})
	}
}

func Test_NewCustomisedURL(t *testing.T) {
	t.Parallel()
	a := assert.New(t)

	p := anyoauth.NewCustomisedURL("key", "secret", "/foo", "http://authURL", "http://tokenURL", "http://profileURL")
	session, err := p.BeginAuth("test_state")
	a.NoError(err)
	s := session.(*anyoauth.Session)
	a.Contains(s.AuthURL, "http://authURL")
}

func Test_Implements_Provider(t *testing.T) {
	t.Parallel()
	a := assert.New(t)
	a.Implements((*goth.Provider)(nil), anyoauth.New("client-key", "client-secret", "/foo"))
}

func Test_BeginAuth(t *testing.T) {
	t.Parallel()
	a := assert.New(t)
	require := require.New(t)

	p := anyoauth.New("client-key", "client-secret", "https://app.example/callback")
	session, err := p.BeginAuth("test_state")
	require.NoError(err)
	s := session.(*anyoauth.Session)

	parsed, err := url.Parse(s.AuthURL)
	require.NoError(err)
	a.Equal("https", parsed.Scheme)
	a.Equal("api.anyoauth.com", parsed.Host)
	a.Equal("/authorize", parsed.Path)

	q := parsed.Query()
	a.Equal("code", q.Get("response_type"))
	a.Equal("client-key", q.Get("client_id"))
	a.Equal("https://app.example/callback", q.Get("redirect_uri"))
	a.Equal("test_state", q.Get("state"))
	a.Equal("google", q.Get("provider"))
	a.Equal("S256", q.Get("code_challenge_method"))
	a.NotEmpty(q.Get("code_challenge"))
	a.NotEmpty(s.CodeVerifier)

	sum := sha256.Sum256([]byte(s.CodeVerifier))
	wantChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
	a.Equal(wantChallenge, q.Get("code_challenge"))
}

func Test_UnmarshalSession(t *testing.T) {
	t.Parallel()
	a := assert.New(t)

	p := anyoauth.New("client-key", "client-secret", "/foo")
	session, err := p.UnmarshalSession(`{"AuthURL":"https://api.anyoauth.com/authorize","CodeVerifier":"verifier","AccessToken":"1234567890"}`)
	a.NoError(err)

	s := session.(*anyoauth.Session)
	a.Equal("https://api.anyoauth.com/authorize", s.AuthURL)
	a.Equal("verifier", s.CodeVerifier)
	a.Equal("1234567890", s.AccessToken)
}

func Test_RefreshTokenUnsupported(t *testing.T) {
	t.Parallel()
	a := assert.New(t)

	p := anyoauth.New("client-key", "client-secret", "/foo")
	a.False(p.RefreshTokenAvailable())

	token, err := p.RefreshToken("refresh-token")
	a.Nil(token)
	a.Error(err)
}

func Test_FetchUser_EndToEnd(t *testing.T) {
	t.Parallel()
	a := assert.New(t)
	require := require.New(t)

	var tokenForm url.Values
	var tokenMethod string
	var profileAuth, profileAccept string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			if err := r.ParseForm(); err != nil {
				t.Errorf("could not parse token form: %v", err)
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			tokenMethod = r.Method
			tokenForm = r.PostForm
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"aop_test_token","token_type":"Bearer","expires_in":900,"scope":"profile"}`))
		case "/profile":
			profileAuth = r.Header.Get("Authorization")
			profileAccept = r.Header.Get("Accept")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"subject":"usr_123","provider":"github","name":"Ada Lovelace","username":"ada","email":"ada@example.com","emailVerified":true,"avatarUrl":"https://cdn.example/ada.png"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	p := anyoauth.NewCustomisedURL(
		"client-key", "client-secret", "https://app.example/callback",
		server.URL+"/authorize", server.URL+"/token", server.URL+"/profile",
		"github",
	)

	session, err := p.BeginAuth("state-123")
	require.NoError(err)
	s := session.(*anyoauth.Session)

	token, err := s.Authorize(p, url.Values{"code": {"auth-code"}})
	require.NoError(err)
	a.Equal("aop_test_token", token)
	a.Equal("aop_test_token", s.AccessToken)
	a.NotEmpty(s.ExpiresAt)

	a.Equal(http.MethodPost, tokenMethod)
	a.Equal("authorization_code", tokenForm.Get("grant_type"))
	a.Equal("client-key", tokenForm.Get("client_id"))
	a.Equal("client-secret", tokenForm.Get("client_secret"))
	a.Equal("auth-code", tokenForm.Get("code"))
	a.Equal("https://app.example/callback", tokenForm.Get("redirect_uri"))
	a.Equal(s.CodeVerifier, tokenForm.Get("code_verifier"))

	user, err := p.FetchUser(s)
	require.NoError(err)
	a.Equal("Bearer aop_test_token", profileAuth)
	a.Equal("application/json", profileAccept)

	a.Equal("anyoauth", user.Provider)
	a.Equal("usr_123", user.UserID)
	a.Equal("Ada Lovelace", user.Name)
	a.Equal("ada", user.NickName)
	a.Equal("ada@example.com", user.Email)
	a.Equal("https://cdn.example/ada.png", user.AvatarURL)
	a.Equal("aop_test_token", user.AccessToken)
	a.Equal(s.ExpiresAt, user.ExpiresAt)
	a.Equal("usr_123", user.RawData["subject"])
	a.Equal("github", user.RawData["provider"])
	a.Equal(true, user.RawData["emailVerified"])
	a.Equal("https://cdn.example/ada.png", user.RawData["avatarUrl"])
}

func Test_FetchUser_NameFallbacks(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		profile  string
		wantName string
	}{
		{
			name:     "name",
			profile:  `{"subject":"usr_1","name":"Full Name","username":"handle","email":"user@example.com"}`,
			wantName: "Full Name",
		},
		{
			name:     "username fallback",
			profile:  `{"subject":"usr_1","name":null,"username":"handle","email":"user@example.com"}`,
			wantName: "handle",
		},
		{
			name:     "email fallback",
			profile:  `{"subject":"usr_1","name":"","username":null,"email":"user@example.com"}`,
			wantName: "user@example.com",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a := assert.New(t)
			require := require.New(t)

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tt.profile))
			}))
			defer server.Close()

			p := anyoauth.NewCustomisedURL("key", "secret", "/foo", server.URL+"/authorize", server.URL+"/token", server.URL)
			user, err := p.FetchUser(&anyoauth.Session{AccessToken: "token"})
			require.NoError(err)
			a.Equal(tt.wantName, user.Name)
		})
	}
}

func Test_FetchUser_Errors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		session    *anyoauth.Session
		statusCode int
		body       string
		wantErr    string
	}{
		{
			name:    "missing access token",
			session: &anyoauth.Session{},
			wantErr: "without accessToken",
		},
		{
			name:       "non-200 profile response",
			session:    &anyoauth.Session{AccessToken: "token"},
			statusCode: http.StatusUnauthorized,
			body:       `{"error":"unauthorized"}`,
			wantErr:    "401",
		},
		{
			name:       "invalid profile json",
			session:    &anyoauth.Session{AccessToken: "token"},
			statusCode: http.StatusOK,
			body:       `not-json`,
			wantErr:    "invalid character",
		},
		{
			name:       "missing subject",
			session:    &anyoauth.Session{AccessToken: "token"},
			statusCode: http.StatusOK,
			body:       `{"provider":"github","name":"No Subject","email":"nosubject@example.com"}`,
			wantErr:    "missing a subject",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a := assert.New(t)

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.statusCode == 0 {
					t.Errorf("profile endpoint should not be called for %s", tt.name)
					http.Error(w, "unexpected request", http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.statusCode)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer server.Close()

			p := anyoauth.NewCustomisedURL("key", "secret", "/foo", server.URL+"/authorize", server.URL+"/token", server.URL+"/profile")
			user, err := p.FetchUser(tt.session)
			if a.Error(err) {
				a.Contains(err.Error(), tt.wantErr)
			}
			a.Empty(user.UserID)
		})
	}
}

func Test_Authorize_Errors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		statusCode int
		body       string
		wantErr    string
	}{
		{
			name:       "token endpoint error",
			statusCode: http.StatusBadRequest,
			body:       `{"error":"invalid_grant"}`,
			wantErr:    "invalid_grant",
		},
		{
			name:       "missing access token",
			statusCode: http.StatusOK,
			body:       `{"token_type":"Bearer","expires_in":900,"scope":"profile"}`,
			wantErr:    "access_token",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a := assert.New(t)

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.statusCode)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer server.Close()

			p := anyoauth.NewCustomisedURL("key", "secret", "/foo", server.URL+"/authorize", server.URL+"/token", server.URL+"/profile")
			session, err := p.BeginAuth("state")
			a.NoError(err)
			s := session.(*anyoauth.Session)

			token, err := s.Authorize(p, url.Values{"code": {"auth-code"}})
			if a.Error(err) {
				a.True(strings.Contains(err.Error(), tt.wantErr), fmt.Sprintf("error %q should contain %q", err.Error(), tt.wantErr))
			}
			a.Empty(token)
			a.Empty(s.AccessToken)
		})
	}
}

// Ensure the anyoauth package's profile JSON decoder accepts the documented
// nullable name/username/email/avatarUrl fields from AnyOAuth's schema.
func Test_FetchUser_NullableProfileFields(t *testing.T) {
	t.Parallel()
	a := assert.New(t)
	require := require.New(t)

	body, err := json.Marshal(map[string]interface{}{
		"subject":       "usr_nullable",
		"provider":      "email",
		"name":          nil,
		"username":      nil,
		"email":         "person@example.com",
		"emailVerified": false,
		"avatarUrl":     nil,
	})
	require.NoError(err)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	defer server.Close()

	p := anyoauth.NewCustomisedURL("key", "secret", "/foo", server.URL+"/authorize", server.URL+"/token", server.URL+"/profile")
	user, err := p.FetchUser(&anyoauth.Session{AccessToken: "token"})
	require.NoError(err)
	a.Equal("usr_nullable", user.UserID)
	a.Equal("person@example.com", user.Name)
	a.Empty(user.NickName)
	a.Equal("person@example.com", user.Email)
	a.Empty(user.AvatarURL)
	a.Equal(false, user.RawData["emailVerified"])
}
