//go:build integration

package auth_test

import (
	"context"
	"testing"

	"github.com/foxcool/psina/auth"
	"github.com/foxcool/psina/entity"
	"github.com/foxcool/psina/provider/local"
	"github.com/foxcool/psina/provider/oauth"
	"github.com/foxcool/psina/provider/wallet"
	"github.com/foxcool/psina/provider/wallet/evm"
	"github.com/foxcool/psina/provider/wallet/evm/evmtest"
	"github.com/foxcool/psina/store/postgres"
	"github.com/foxcool/psina/token"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stubGoogle signs in whoever info names.
type stubGoogle struct{ info oauth.UserInfo }

func (*stubGoogle) ProviderName() string { return entity.ProviderTypeGoogle }

func (*stubGoogle) AuthCodeURL(p oauth.AuthParams) (string, error) {
	return "https://idp.example.com/auth?state=" + p.State, nil
}

func (g *stubGoogle) ExchangeCode(context.Context, string, oauth.AuthParams) (*oauth.UserInfo, error) {
	info := g.info
	return &info, nil
}

func TestIntegration_ClosedRegistration(t *testing.T) {
	const password = "SecurePassword123!"
	ctx := context.Background()
	testDB.MustTruncate(t)
	store := postgres.New(testDB.Pool)
	issuer, err := token.New()
	require.NoError(t, err)
	google := &stubGoogle{}

	newService := func(opts ...auth.ServiceOption) *auth.Service {
		opts = append(opts,
			auth.WithOAuth([]oauth.Provider{google}, store, store, auth.OAuthConfig{}),
			auth.WithWallet(wallet.NewDispatcher(evm.New("ethereum", 1)), store, store,
				auth.WalletConfig{Domain: "app.example.com", URI: "https://app.example.com"}),
		)
		return auth.NewService(store, store, issuer, []auth.Provider{local.New(store, store)}, opts...)
	}
	oauthSignIn := func(svc *auth.Service, sub, email string) (*auth.OAuthCallbackResult, error) {
		google.info = oauth.UserInfo{ExternalID: sub, Email: email, EmailVerified: true}
		const redirect = "https://app.example.com/cb"
		flow, err := svc.GetOAuthURL(ctx, entity.ProviderTypeGoogle, redirect)
		require.NoError(t, err)
		return svc.OAuthCallback(ctx, auth.OAuthCallbackRequest{
			Provider: entity.ProviderTypeGoogle, Code: "code", State: flow.State, RedirectURI: redirect, Binding: flow.Binding,
		})
	}
	walletSignIn := func(svc *auth.Service, key string) (*auth.WalletAuthResult, error) {
		signer, err := evmtest.NewSigner(key)
		require.NoError(t, err)
		ch, err := svc.GetChallenge(ctx, "ethereum", signer.Address)
		require.NoError(t, err)
		return svc.AuthenticateWallet(ctx, auth.WalletAuthRequest{
			Chain: "ethereum", Address: signer.Address, Nonce: ch.Nonce, Signature: signer.Sign(ch.Message),
		})
	}
	countUsers := func() int {
		var n int
		require.NoError(t, testDB.Pool.QueryRow(ctx, "SELECT count(*) FROM users").Scan(&n))
		return n
	}

	// With the mode unset all three paths create a user.
	open := newService()
	byPassword, err := open.Register(ctx, "password@example.com", password)
	require.NoError(t, err)
	byOAuth, err := oauthSignIn(open, "sub-old", "oauth@example.com")
	require.NoError(t, err)
	require.True(t, byOAuth.IsNewUser)
	byWallet, err := walletSignIn(open, evmtest.Key0)
	require.NoError(t, err)
	require.True(t, byWallet.IsNewUser)
	require.Equal(t, 3, countUsers())

	closed := newService(auth.WithClosedRegistration())

	t.Run("sign-ups are refused and create no user", func(t *testing.T) {
		_, err := closed.Register(ctx, "new@example.com", password)
		assert.ErrorIs(t, err, auth.ErrRegistrationClosed)
		_, err = closed.Register(ctx, "password@example.com", password)
		assert.ErrorIs(t, err, auth.ErrRegistrationClosed)
		assert.NotErrorIs(t, err, auth.ErrUserExists, "a taken email gets the same answer")
		_, err = oauthSignIn(closed, "sub-new", "new@example.com")
		assert.ErrorIs(t, err, auth.ErrRegistrationClosed)
		_, err = walletSignIn(closed, evmtest.Key1)
		assert.ErrorIs(t, err, auth.ErrRegistrationClosed)
		assert.Equal(t, 3, countUsers())
	})

	t.Run("existing users sign in", func(t *testing.T) {
		login, err := closed.Login(ctx, "password@example.com", password)
		require.NoError(t, err)
		assert.Equal(t, byPassword.UserID, login.UserID)
		viaOAuth, err := oauthSignIn(closed, "sub-old", "oauth@example.com")
		require.NoError(t, err)
		assert.Equal(t, byOAuth.UserID, viaOAuth.UserID)
		viaWallet, err := walletSignIn(closed, evmtest.Key0)
		require.NoError(t, err)
		assert.Equal(t, byWallet.UserID, viaWallet.UserID)
		_, err = closed.Refresh(ctx, login.TokenPair.RefreshToken)
		assert.NoError(t, err)
		assert.Equal(t, 3, countUsers())
	})
}
