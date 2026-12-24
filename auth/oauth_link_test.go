package auth

import (
	"context"
	"sync"
	"testing"

	"github.com/foxcool/psina/entity"
	"github.com/foxcool/psina/store/memory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const linkTestEmail = "user@example.com"

// linkService has Google and GitHub, each reporting its own account with
// linkTestEmail verified.
func linkService(t *testing.T) (*Service, *memory.Store) {
	t.Helper()
	info := verifiedInfo("gh-1", linkTestEmail)
	return setupOAuthService(t, OAuthConfig{},
		newFakeGoogle(verifiedInfo("sub-1", linkTestEmail)),
		&fakeOAuthProvider{name: entity.ProviderTypeGitHub, info: &info})
}

func signInWith(svc *Service, provider string) (*OAuthCallbackResult, error) {
	ctx := context.Background()
	flow, err := svc.GetOAuthURL(ctx, provider, testRedirectURI)
	if err != nil {
		return nil, err
	}
	return svc.OAuthCallback(ctx, OAuthCallbackRequest{
		Provider: provider, Code: "code", State: flow.State, RedirectURI: testRedirectURI, Binding: flow.Binding,
	})
}

// An account is linked by email once; the linked provider keeps signing in.
func TestOAuth_AutoLinkOnlyWithoutIdentity(t *testing.T) {
	ctx := context.Background()
	for _, existing := range []bool{true, false} {
		name := "account created by the first sign-in"
		if existing {
			name = "account created beforehand"
		}
		t.Run(name, func(t *testing.T) {
			svc, memStore := linkService(t)
			if existing {
				require.NoError(t, memStore.Create(ctx, &entity.User{ID: "user-1", Email: linkTestEmail}))
			}

			first, err := signInWith(svc, entity.ProviderTypeGoogle)
			require.NoError(t, err)
			assert.Equal(t, existing, first.Linked)

			_, err = signInWith(svc, entity.ProviderTypeGitHub)
			require.ErrorIs(t, err, ErrOAuthAccountHasIdentity)

			again, err := signInWith(svc, entity.ProviderTypeGoogle)
			require.NoError(t, err)
			assert.Equal(t, first.UserID, again.UserID)
			_, err = svc.Refresh(ctx, first.TokenPair.RefreshToken)
			assert.NoError(t, err, "the refused sign-in ends no session")
		})
	}
}

// Links made before keep working, however many there are.
func TestOAuth_ExistingLinksSignIn(t *testing.T) {
	ctx := context.Background()
	svc, memStore := linkService(t)
	require.NoError(t, memStore.Create(ctx, &entity.User{ID: "user-1", Email: linkTestEmail}))
	for provider, externalID := range map[string]string{entity.ProviderTypeGoogle: "sub-1", entity.ProviderTypeGitHub: "gh-1"} {
		require.NoError(t, memStore.SaveOAuthIdentity(ctx, &entity.OAuthIdentity{
			ID: externalID, UserID: "user-1", Provider: provider, ExternalID: externalID,
		}))
	}
	for _, provider := range []string{entity.ProviderTypeGoogle, entity.ProviderTypeGitHub} {
		res, err := signInWith(svc, provider)
		require.NoError(t, err, provider)
		assert.Equal(t, "user-1", res.UserID)
	}
}

// Of two concurrent first sign-ins with one email, one gets the account.
func TestOAuth_ConcurrentFirstSignIns(t *testing.T) {
	ctx := context.Background()
	for range 20 {
		for _, existing := range []bool{true, false} {
			svc, memStore := linkService(t)
			if existing {
				require.NoError(t, memStore.Create(ctx, &entity.User{ID: "user-1", Email: linkTestEmail}))
			}
			errs := make([]error, 2)
			var wg sync.WaitGroup
			for i, provider := range []string{entity.ProviderTypeGoogle, entity.ProviderTypeGitHub} {
				wg.Go(func() { _, errs[i] = signInWith(svc, provider) })
			}
			wg.Wait()

			if errs[0] != nil {
				errs[0], errs[1] = errs[1], errs[0]
			}
			require.NoError(t, errs[0])
			require.ErrorIs(t, errs[1], ErrOAuthAccountHasIdentity)
			user, err := memStore.GetByEmail(ctx, linkTestEmail)
			require.NoError(t, err)
			identities, err := memStore.ListOAuthIdentities(ctx, user.ID)
			require.NoError(t, err)
			assert.Len(t, identities, 1)
		}
	}
}
