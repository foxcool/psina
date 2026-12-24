//go:build integration

package auth_test

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/foxcool/psina/auth"
	"github.com/foxcool/psina/entity"
	"github.com/foxcool/psina/provider/oauth"
	"github.com/foxcool/psina/store/postgres"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stubOAuth reports a fixed account of its own with a verified email.
type stubOAuth struct{ name, email string }

func (s stubOAuth) ProviderName() string { return s.name }

func (s stubOAuth) AuthCodeURL(p oauth.AuthParams) (string, error) {
	return "https://idp.example.com/auth?state=" + p.State, nil
}

func (s stubOAuth) ExchangeCode(context.Context, string, oauth.AuthParams) (*oauth.UserInfo, error) {
	return &oauth.UserInfo{ExternalID: s.name + "-" + s.email, Email: s.email, EmailVerified: true}, nil
}

// Of two concurrent first sign-ins with one email, one gets the account; it
// keeps signing in, and the other provider is refused from then on.
func TestIntegration_ConcurrentFirstOAuthSignIns(t *testing.T) {
	ctx := context.Background()
	store := postgres.New(testDB.Pool)
	const redirect = "https://app.example.com/cb"
	providers := []string{entity.ProviderTypeGoogle, entity.ProviderTypeGitHub}
	signIn := func(svc *auth.Service, provider string) error {
		flow, err := svc.GetOAuthURL(ctx, provider, redirect)
		if err != nil {
			return err
		}
		_, err = svc.OAuthCallback(ctx, auth.OAuthCallbackRequest{
			Provider: provider, Code: "code", State: flow.State, RedirectURI: redirect, Binding: flow.Binding,
		})
		return err
	}

	for i := range 10 {
		for _, existing := range []bool{true, false} {
			t.Run(fmt.Sprintf("existing=%t/%d", existing, i), func(t *testing.T) {
				const email = "user@example.com"
				var stubs []oauth.Provider
				for _, name := range providers {
					stubs = append(stubs, stubOAuth{name, email})
				}
				svc := getTestService(t, auth.WithOAuth(stubs, store, store, auth.OAuthConfig{}))
				if existing {
					require.NoError(t, store.Create(ctx, &entity.User{ID: uuid.NewString(), Email: email}))
				}

				errs := make([]error, len(providers))
				var wg sync.WaitGroup
				for i, provider := range providers {
					wg.Go(func() { errs[i] = signIn(svc, provider) })
				}
				wg.Wait()

				winner, loser := 0, 1
				if errs[winner] != nil {
					winner, loser = loser, winner
				}
				require.NoError(t, errs[winner])
				require.ErrorIs(t, errs[loser], auth.ErrOAuthAccountHasIdentity)
				assert.NoError(t, signIn(svc, providers[winner]))
				assert.ErrorIs(t, signIn(svc, providers[loser]), auth.ErrOAuthAccountHasIdentity)

				user, err := store.GetByEmail(ctx, email)
				require.NoError(t, err)
				identities, err := store.ListOAuthIdentities(ctx, user.ID)
				require.NoError(t, err)
				assert.Len(t, identities, 1)
			})
		}
	}
}
