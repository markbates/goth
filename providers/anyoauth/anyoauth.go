// Package anyoauth implements the OAuth2 protocol for authenticating users
// through AnyOAuth (https://anyoauth.com), an OAuth 2.0 broker for Google,
// GitHub and passwordless email.
//
// This package can be used as a reference implementation of an OAuth2 provider for Goth.
package anyoauth

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/markbates/goth"
	"golang.org/x/oauth2"
)

// These vars define the default Authentication, Token, and Profile URLs for AnyOAuth.
var (
	AuthURL    = "https://api.anyoauth.com/authorize"
	TokenURL   = "https://api.anyoauth.com/v1/token"
	ProfileURL = "https://api.anyoauth.com/v1/profile"
)

// DefaultProvider is the upstream identity provider AnyOAuth uses when no
// provider is passed to New or NewCustomisedURL.
const DefaultProvider = "google"

var supportedProviders = map[string]bool{
	"google": true,
	"github": true,
	"email":  true,
}

// Provider is the implementation of `goth.Provider` for accessing AnyOAuth.
type Provider struct {
	ClientKey    string
	Secret       string
	CallbackURL  string
	HTTPClient   *http.Client
	config       *oauth2.Config
	providerName string
	provider     string
	profileURL   string
}

// New creates a new AnyOAuth provider and sets up important connection details.
// You should always call `anyoauth.New` to get a new provider. Never try to
// create one manually.
//
// The optional provider argument selects the upstream identity provider shown
// by AnyOAuth's authorization page: "google" (the default), "github" or
// "email". An empty or unsupported value falls back to "google".
func New(clientKey, secret, callbackURL string, provider ...string) *Provider {
	return NewCustomisedURL(clientKey, secret, callbackURL, AuthURL, TokenURL, ProfileURL, provider...)
}

// NewCustomisedURL is similar to New(...) but can be used to set custom URLs
// to connect to (for example a self-hosted AnyOAuth instance or a test server).
func NewCustomisedURL(clientKey, secret, callbackURL, authURL, tokenURL, profileURL string, provider ...string) *Provider {
	p := &Provider{
		ClientKey:    clientKey,
		Secret:       secret,
		CallbackURL:  callbackURL,
		providerName: "anyoauth",
		profileURL:   profileURL,
	}
	p.provider = normalizeProvider(provider)
	p.config = newConfig(p, authURL, tokenURL)
	return p
}

func normalizeProvider(provider []string) string {
	if len(provider) == 0 || provider[0] == "" {
		return DefaultProvider
	}
	if !supportedProviders[provider[0]] {
		return DefaultProvider
	}
	return provider[0]
}

// Name is the name used to retrieve this provider later.
func (p *Provider) Name() string {
	return p.providerName
}

// SetName is to update the name of the provider (needed in case of multiple providers of 1 type).
func (p *Provider) SetName(name string) {
	p.providerName = name
}

// Client returns an HTTP client to be used in all fetch operations.
func (p *Provider) Client() *http.Client {
	return goth.HTTPClientWithFallBack(p.HTTPClient)
}

// Debug is a no-op for the anyoauth package.
func (p *Provider) Debug(debug bool) {}

// BeginAuth asks AnyOAuth for an authentication end-point and generates the
// PKCE verifier/challenge pair required by AnyOAuth.
func (p *Provider) BeginAuth(state string) (goth.Session, error) {
	verifier := oauth2.GenerateVerifier()
	return &Session{
		AuthURL: p.config.AuthCodeURL(state,
			oauth2.SetAuthURLParam("provider", p.provider),
			oauth2.S256ChallengeOption(verifier),
		),
		CodeVerifier: verifier,
	}, nil
}

// profile is the JSON returned by AnyOAuth's GET /v1/profile endpoint.
type profile struct {
	Subject       string `json:"subject"`
	Provider      string `json:"provider"`
	Name          string `json:"name"`
	Username      string `json:"username"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"emailVerified"`
	AvatarURL     string `json:"avatarUrl"`
}

// FetchUser will go to AnyOAuth and access basic information about the user.
// The full profile response, including emailVerified, is available in RawData.
func (p *Provider) FetchUser(session goth.Session) (goth.User, error) {
	sess := session.(*Session)
	user := goth.User{
		AccessToken:  sess.AccessToken,
		Provider:     p.Name(),
		RefreshToken: sess.RefreshToken,
		ExpiresAt:    sess.ExpiresAt,
	}

	if user.AccessToken == "" {
		// data is not yet retrieved since accessToken is still empty
		return user, fmt.Errorf("%s cannot get user information without accessToken", p.providerName)
	}

	req, err := http.NewRequest(http.MethodGet, p.profileURL, nil)
	if err != nil {
		return user, err
	}
	req.Header.Set("Authorization", "Bearer "+sess.AccessToken)
	req.Header.Set("Accept", "application/json")

	response, err := p.Client().Do(req)
	if err != nil {
		if response != nil {
			response.Body.Close()
		}
		return user, err
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return user, fmt.Errorf("%s responded with a %d trying to fetch user information", p.providerName, response.StatusCode)
	}

	bits, err := io.ReadAll(response.Body)
	if err != nil {
		return user, err
	}

	if err := json.Unmarshal(bits, &user.RawData); err != nil {
		return user, err
	}

	var u profile
	if err := json.Unmarshal(bits, &u); err != nil {
		return user, err
	}

	if u.Subject == "" {
		return user, errors.New("anyoauth profile is missing a subject")
	}

	user.UserID = u.Subject
	user.Name = u.Name
	if user.Name == "" {
		user.Name = u.Username
	}
	if user.Name == "" {
		user.Name = u.Email
	}
	user.NickName = u.Username
	user.Email = u.Email
	user.AvatarURL = u.AvatarURL

	return user, nil
}

func newConfig(provider *Provider, authURL, tokenURL string) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     provider.ClientKey,
		ClientSecret: provider.Secret,
		RedirectURL:  provider.CallbackURL,
		Endpoint: oauth2.Endpoint{
			AuthURL:   authURL,
			TokenURL:  tokenURL,
			AuthStyle: oauth2.AuthStyleInParams,
		},
	}
}

// RefreshTokenAvailable reports whether AnyOAuth's default OAuth2 flow issues
// refresh tokens. It does not; users must re-authenticate when the access
// token expires.
func (p *Provider) RefreshTokenAvailable() bool {
	return false
}

// RefreshToken is not supported by AnyOAuth's default OAuth2 flow.
func (p *Provider) RefreshToken(refreshToken string) (*oauth2.Token, error) {
	return nil, errors.New("anyoauth: refresh tokens are not supported; re-authenticate instead")
}
