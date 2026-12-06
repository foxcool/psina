package auth

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/foxcool/psina/entity"
	"github.com/foxcool/psina/provider/oauth"
	"github.com/foxcool/psina/store"
	"github.com/foxcool/psina/store/memory"
	"github.com/foxcool/psina/token"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testRedirectURI = "https://app.example.com/oauth/callback"

// fakeOAuthProvider records the params it receives and returns a fixed identity.
type fakeOAuthProvider struct {
	name        string
	info        *oauth.UserInfo
	exchangeErr error
	authParams  oauth.AuthParams
	exchParams  oauth.AuthParams
	exchanges   int
}

func (f *fakeOAuthProvider) ProviderName() string { return f.name }

func (f *fakeOAuthProvider) AuthCodeURL(p oauth.AuthParams) (string, error) {
	if p.RedirectURI != testRedirectURI {
		return "", oauth.ErrRedirectURINotAllowed
	}
	f.authParams = p
	return "https://idp.example.com/auth?state=" + p.State, nil
}

func (f *fakeOAuthProvider) ExchangeCode(_ context.Context, _ string, p oauth.AuthParams) (*oauth.UserInfo, error) {
	f.exchanges++
	f.exchParams = p
	if f.exchangeErr != nil {
		return nil, f.exchangeErr
	}
	info := *f.info
	return &info, nil
}

func newFakeGoogle(info oauth.UserInfo) *fakeOAuthProvider {
	return &fakeOAuthProvider{name: entity.ProviderTypeGoogle, info: &info}
}

// countingChallenges counts saved challenges.
type countingChallenges struct {
	ChallengeStore
	saves int
}

func (c *countingChallenges) SaveChallenge(ctx context.Context, ch *entity.Challenge) error {
	c.saves++
	return c.ChallengeStore.SaveChallenge(ctx, ch)
}

func setupOAuthService(t *testing.T, cfg OAuthConfig, providers ...oauth.Provider) (*Service, *memory.Store) {
	t.Helper()
	memStore := memory.New()
	return newOAuthService(t, memStore, WithOAuth(providers, memStore, memStore, cfg)), memStore
}

// newOAuthService builds a service over memStore with the given OAuth wiring.
func newOAuthService(t *testing.T, memStore *memory.Store, withOAuth ServiceOption, opts ...ServiceOption) *Service {
	t.Helper()
	issuer, err := token.New()
	require.NoError(t, err)
	opts = append([]ServiceOption{withOAuth}, opts...)
	return NewService(memStore, memStore, issuer, []Provider{&mockProvider{}}, opts...)
}

// startFlow runs GetOAuthURL and returns the callback request the browser would send.
func startFlow(t *testing.T, svc *Service) OAuthCallbackRequest {
	t.Helper()
	res, err := svc.GetOAuthURL(context.Background(), entity.ProviderTypeGoogle, testRedirectURI)
	require.NoError(t, err)
	return OAuthCallbackRequest{
		Provider:    entity.ProviderTypeGoogle,
		Code:        "auth-code",
		State:       res.State,
		RedirectURI: testRedirectURI,
		Binding:     res.Binding,
	}
}

func verifiedInfo(sub, email string) oauth.UserInfo {
	return oauth.UserInfo{ExternalID: sub, Email: email, EmailVerified: true}
}

func TestOAuth_NewUser(t *testing.T) {
	ctx := context.Background()
	google := newFakeGoogle(verifiedInfo("sub-1", "New@Example.com"))
	svc, memStore := setupOAuthService(t, OAuthConfig{}, google)

	req := startFlow(t, svc)
	res, err := svc.OAuthCallback(ctx, req)
	require.NoError(t, err)

	assert.True(t, res.IsNewUser)
	assert.Equal(t, "new@example.com", res.Email, "provider email is normalized")

	// Server-side flow values reach the exchange unchanged.
	assert.Equal(t, google.authParams, google.exchParams)
	assert.NotEmpty(t, google.exchParams.CodeVerifier)
	assert.NotEmpty(t, google.exchParams.Nonce)

	identity, err := memStore.GetOAuthIdentity(ctx, entity.ProviderTypeGoogle, "sub-1")
	require.NoError(t, err)
	assert.Equal(t, res.UserID, identity.UserID)

	claims, err := svc.Verify(ctx, res.TokenPair.AccessToken)
	require.NoError(t, err)
	assert.Equal(t, res.UserID, claims.UserID)
}

func TestOAuth_ExistingIdentity(t *testing.T) {
	ctx := context.Background()
	// The provider reports another, unverified email: the link is by external
	// id, so it neither matters nor leaks into the token.
	google := newFakeGoogle(oauth.UserInfo{ExternalID: "sub-1", Email: "other@example.com"})
	svc, memStore := setupOAuthService(t, OAuthConfig{}, google)

	user := &entity.User{ID: "user-1", Email: "user@example.com", Roles: []string{"admin"}}
	require.NoError(t, memStore.Create(ctx, user))
	require.NoError(t, memStore.SaveOAuthIdentity(ctx, &entity.OAuthIdentity{
		ID: "id-1", UserID: user.ID, Provider: entity.ProviderTypeGoogle, ExternalID: "sub-1",
	}))

	res, err := svc.OAuthCallback(ctx, startFlow(t, svc))
	require.NoError(t, err)
	assert.False(t, res.IsNewUser)
	assert.Equal(t, user.ID, res.UserID)
	assert.Equal(t, user.Email, res.Email)

	claims, err := svc.Verify(ctx, res.TokenPair.AccessToken)
	require.NoError(t, err)
	assert.Equal(t, user.Email, claims.Email)
	assert.Equal(t, []string{"admin"}, claims.Roles)
}

func TestOAuth_LinkOrCreate(t *testing.T) {
	tests := []struct {
		name     string
		cfg      OAuthConfig
		info     oauth.UserInfo
		existing bool
		password bool // the existing account holds a password
		wantErr  error
		wantNew  bool
	}{
		{name: "verified email links passwordless account", info: verifiedInfo("sub-1", "local@example.com"), existing: true},
		// The password holder may not own the address; the verified owner
		// takes the account over (TestOAuth_PasswordAccountTakeover).
		{name: "password account is taken over", info: verifiedInfo("sub-1", "local@example.com"), existing: true, password: true},
		{name: "unverified email does not link", info: oauth.UserInfo{ExternalID: "sub-1", Email: "local@example.com"}, existing: true, wantErr: ErrOAuthEmailUnverified},
		{name: "unverified email does not create", info: oauth.UserInfo{ExternalID: "sub-1", Email: "fresh@example.com"}, wantErr: ErrOAuthEmailUnverified},
		{name: "auto-link disabled", cfg: OAuthConfig{DisableAutoLinkEmail: true}, info: verifiedInfo("sub-1", "local@example.com"), existing: true, wantErr: ErrOAuthLinkDisabled},
		{name: "auto-link disabled still creates", cfg: OAuthConfig{DisableAutoLinkEmail: true}, info: verifiedInfo("sub-1", "fresh@example.com"), wantNew: true},
		{name: "missing email", info: verifiedInfo("sub-1", ""), wantErr: ErrOAuthEmailRequired},
		{name: "invalid email", info: verifiedInfo("sub-1", "not-an-email"), wantErr: ErrOAuthEmailRequired},
		{name: "overlong email", info: verifiedInfo("sub-1", strings.Repeat("a", MaxEmailLength)+"@example.com"), wantErr: ErrOAuthEmailRequired},
		{name: "missing external id", info: verifiedInfo("", "fresh@example.com"), wantErr: ErrOAuthExchangeFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			svc, memStore := setupOAuthService(t, tt.cfg, newFakeGoogle(tt.info))
			local := &entity.User{ID: "local-user", Email: "local@example.com"}
			require.NoError(t, memStore.Create(ctx, local))
			if tt.password {
				require.NoError(t, memStore.SavePasswordHash(ctx, local.ID, "hash"))
			}

			res, err := svc.OAuthCallback(ctx, startFlow(t, svc))
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				_, err := memStore.GetOAuthIdentity(ctx, entity.ProviderTypeGoogle, "sub-1")
				assert.ErrorIs(t, err, store.ErrOAuthIdentityNotFound, "no identity on failure")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantNew, res.IsNewUser)
			if tt.existing {
				assert.Equal(t, local.ID, res.UserID)
			}
		})
	}
}

func TestOAuth_PasswordAccountTakeover(t *testing.T) {
	ctx := context.Background()
	now := time.Now()

	// setup stores a password account for local@example.com with a live
	// session and a PAT, as its registrant would have.
	setup := func(t *testing.T, info oauth.UserInfo) (*Service, *memory.Store) {
		t.Helper()
		svc, memStore := setupOAuthService(t, OAuthConfig{}, newFakeGoogle(info))
		require.NoError(t, memStore.Create(ctx, &entity.User{ID: "local-user", Email: "local@example.com"}))
		require.NoError(t, memStore.SavePasswordHash(ctx, "local-user", "hash"))
		require.NoError(t, memStore.SaveRefreshToken(ctx, &entity.RefreshToken{
			Hash: "squatter-session", UserID: "local-user", ExpiresAt: now.Add(time.Hour),
		}))
		require.NoError(t, memStore.SavePAT(ctx, &entity.PersonalAccessToken{
			ID: "pat-1", Hash: "squatter-pat", UserID: "local-user", Name: "ci",
		}))
		return svc, memStore
	}
	assertSquatterKept := func(t *testing.T, memStore *memory.Store) {
		t.Helper()
		_, err := memStore.GetPasswordHash(ctx, "local-user")
		require.NoError(t, err, "password kept")
		rt, err := memStore.GetRefreshToken(ctx, "squatter-session")
		require.NoError(t, err)
		assert.False(t, rt.Revoked, "session kept")
		_, err = memStore.GetPAT(ctx, "squatter-pat")
		require.NoError(t, err, "PAT kept")
		_, err = memStore.GetOAuthIdentity(ctx, entity.ProviderTypeGoogle, "sub-1")
		assert.ErrorIs(t, err, store.ErrOAuthIdentityNotFound, "not linked")
	}

	t.Run("verified email takes over the password account", func(t *testing.T) {
		svc, memStore := setup(t, verifiedInfo("sub-1", "local@example.com"))

		res, err := svc.OAuthCallback(ctx, startFlow(t, svc))
		require.NoError(t, err)
		assert.Equal(t, "local-user", res.UserID)
		assert.False(t, res.IsNewUser)
		assert.True(t, res.Linked)
		assert.True(t, res.PasswordDropped)

		_, err = memStore.GetPasswordHash(ctx, "local-user")
		assert.ErrorIs(t, err, store.ErrCredentialNotFound, "password dropped")
		rt, err := memStore.GetRefreshToken(ctx, "squatter-session")
		require.NoError(t, err)
		assert.True(t, rt.Revoked, "squatter session ended")
		_, err = memStore.GetPAT(ctx, "squatter-pat")
		assert.ErrorIs(t, err, store.ErrTokenNotFound, "squatter PAT deleted")
		identity, err := memStore.GetOAuthIdentity(ctx, entity.ProviderTypeGoogle, "sub-1")
		require.NoError(t, err)
		assert.Equal(t, "local-user", identity.UserID)

		// The owner's own new session survives the takeover.
		_, err = svc.Refresh(ctx, res.TokenPair.RefreshToken)
		require.NoError(t, err)
	})

	refused := []struct {
		name    string
		info    oauth.UserInfo
		stage   func(t *testing.T, memStore *memory.Store)
		wantErr error
	}{
		{
			name: "account with an oauth identity",
			info: verifiedInfo("sub-1", "local@example.com"),
			stage: func(t *testing.T, memStore *memory.Store) {
				require.NoError(t, memStore.SaveOAuthIdentity(ctx, &entity.OAuthIdentity{
					ID: "gh", UserID: "local-user", Provider: entity.ProviderTypeGitHub, ExternalID: "42",
				}))
			},
			wantErr: ErrOAuthAccountHasPassword,
		},
		{
			name: "account with a wallet identity",
			info: verifiedInfo("sub-1", "local@example.com"),
			stage: func(t *testing.T, memStore *memory.Store) {
				require.NoError(t, memStore.SaveWalletIdentity(ctx, &entity.WalletIdentity{
					ID: "w", UserID: "local-user", Chain: "ethereum", Address: "0x0000000000000000000000000000000000000001",
				}))
			},
			wantErr: ErrOAuthAccountHasPassword,
		},
		{
			name:    "provider reports the email unverified",
			info:    oauth.UserInfo{ExternalID: "sub-1", Email: "local@example.com"},
			wantErr: ErrOAuthEmailUnverified,
		},
	}
	for _, tt := range refused {
		t.Run(tt.name+" changes nothing", func(t *testing.T) {
			svc, memStore := setup(t, tt.info)
			if tt.stage != nil {
				tt.stage(t, memStore)
			}

			_, err := svc.OAuthCallback(ctx, startFlow(t, svc))
			require.ErrorIs(t, err, tt.wantErr)
			assertSquatterKept(t, memStore)
		})
	}
}

func TestOAuth_StateRejected(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name   string
		mutate func(*OAuthCallbackRequest)
	}{
		{"unknown state", func(r *OAuthCallbackRequest) { r.State = "forged" }},
		{"empty state", func(r *OAuthCallbackRequest) { r.State = "" }},
		{"empty code", func(r *OAuthCallbackRequest) { r.Code = "" }},
		{"other redirect uri", func(r *OAuthCallbackRequest) { r.RedirectURI = "https://evil.example.com/cb" }},
		{"other provider", func(r *OAuthCallbackRequest) { r.Provider = entity.ProviderTypeGitHub }},
		{"other browser", func(r *OAuthCallbackRequest) { r.Binding = "attacker-binding" }},
		{"no binding", func(r *OAuthCallbackRequest) { r.Binding = "" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			google := newFakeGoogle(verifiedInfo("sub-1", "user@example.com"))
			github := &fakeOAuthProvider{name: entity.ProviderTypeGitHub, info: google.info}
			svc, _ := setupOAuthService(t, OAuthConfig{}, google, github)

			req := startFlow(t, svc)
			bad := req
			tt.mutate(&bad)
			_, err := svc.OAuthCallback(ctx, bad)
			require.ErrorIs(t, err, ErrOAuthStateInvalid)
			assert.Zero(t, google.exchanges+github.exchanges, "no exchange on a rejected state")

			// A rejected callback must not burn the legitimate one.
			_, err = svc.OAuthCallback(ctx, req)
			require.NoError(t, err)
		})
	}
}

func TestOAuth_StateSingleUse(t *testing.T) {
	ctx := context.Background()
	google := newFakeGoogle(verifiedInfo("sub-1", "user@example.com"))
	svc, _ := setupOAuthService(t, OAuthConfig{}, google)

	req := startFlow(t, svc)
	_, err := svc.OAuthCallback(ctx, req)
	require.NoError(t, err)

	_, err = svc.OAuthCallback(ctx, req)
	require.ErrorIs(t, err, ErrOAuthStateInvalid)
	assert.Equal(t, 1, google.exchanges)
}

func TestOAuth_StateExpired(t *testing.T) {
	ctx := context.Background()
	clock := newFakeClock()
	google := newFakeGoogle(verifiedInfo("sub-1", "user@example.com"))
	memStore := memory.New()
	svc := newOAuthService(t, memStore,
		WithOAuth([]oauth.Provider{google}, memStore, memStore, OAuthConfig{StateTTL: time.Minute}),
		WithClock(clock.Now))

	req := startFlow(t, svc)
	clock.Advance(time.Minute)
	_, err := svc.OAuthCallback(ctx, req)
	require.ErrorIs(t, err, ErrOAuthStateInvalid)
	assert.Zero(t, google.exchanges)
}

func TestOAuth_ExchangeFailureBurnsState(t *testing.T) {
	ctx := context.Background()
	google := newFakeGoogle(verifiedInfo("sub-1", "user@example.com"))
	google.exchangeErr = oauth.ErrInvalidToken
	svc, _ := setupOAuthService(t, OAuthConfig{}, google)

	req := startFlow(t, svc)
	_, err := svc.OAuthCallback(ctx, req)
	require.ErrorIs(t, err, ErrOAuthExchangeFailed)
	require.ErrorIs(t, err, oauth.ErrInvalidToken)

	google.exchangeErr = nil
	_, err = svc.OAuthCallback(ctx, req)
	require.ErrorIs(t, err, ErrOAuthStateInvalid)
}

func TestOAuth_GetURL(t *testing.T) {
	ctx := context.Background()
	google := newFakeGoogle(verifiedInfo("sub-1", "user@example.com"))
	memStore := memory.New()
	challenges := &countingChallenges{ChallengeStore: memStore}
	svc := newOAuthService(t, memStore, WithOAuth([]oauth.Provider{google}, memStore, challenges, OAuthConfig{}))

	_, err := svc.GetOAuthURL(ctx, entity.ProviderTypeGoogle, "https://evil.example.com/cb")
	require.ErrorIs(t, err, oauth.ErrRedirectURINotAllowed)
	assert.Zero(t, challenges.saves, "rejected redirect uri leaves no state behind")

	_, err = svc.GetOAuthURL(ctx, entity.ProviderTypeGitHub, testRedirectURI)
	require.ErrorIs(t, err, ErrOAuthProviderUnknown)

	a, err := svc.GetOAuthURL(ctx, entity.ProviderTypeGoogle, testRedirectURI)
	require.NoError(t, err)
	b, err := svc.GetOAuthURL(ctx, entity.ProviderTypeGoogle, testRedirectURI)
	require.NoError(t, err)
	assert.NotEqual(t, a.State, b.State)
	assert.NotEqual(t, a.Binding, b.Binding)
	assert.Len(t, a.State, base64.RawURLEncoding.EncodedLen(oauthSecretBytes))
	assert.Equal(t, 2, challenges.saves)
}

func TestOAuth_Disabled(t *testing.T) {
	ctx := context.Background()
	svc, _ := setupTestService(t)

	_, err := svc.GetOAuthURL(ctx, entity.ProviderTypeGoogle, testRedirectURI)
	require.ErrorIs(t, err, ErrOAuthDisabled)
	_, err = svc.OAuthCallback(ctx, OAuthCallbackRequest{Provider: entity.ProviderTypeGoogle})
	require.ErrorIs(t, err, ErrOAuthDisabled)
}

func TestOAuth_DuplicateProviderPanics(t *testing.T) {
	google := newFakeGoogle(verifiedInfo("sub-1", "user@example.com"))
	memStore := memory.New()
	assert.PanicsWithValue(t, `auth: duplicate oauth provider "google"`, func() {
		WithOAuth([]oauth.Provider{google, google}, memStore, memStore, OAuthConfig{})
	})
}

func TestOAuth_NilStorePanics(t *testing.T) {
	google := newFakeGoogle(verifiedInfo("sub-1", "user@example.com"))
	memStore := memory.New()
	assert.Panics(t, func() {
		WithOAuth([]oauth.Provider{google}, memStore, nil, OAuthConfig{})
	})
}

// raceIdentities hides an existing identity from the first lookup, as if a
// concurrent callback linked the provider account in between.
type raceIdentities struct {
	OAuthIdentityStore
	lookups int
}

func (r *raceIdentities) GetOAuthIdentity(ctx context.Context, provider, externalID string) (*entity.OAuthIdentity, error) {
	r.lookups++
	if r.lookups == 1 {
		return nil, store.ErrOAuthIdentityNotFound
	}
	return r.OAuthIdentityStore.GetOAuthIdentity(ctx, provider, externalID)
}

func TestOAuth_ConcurrentLinkWins(t *testing.T) {
	ctx := context.Background()
	google := newFakeGoogle(verifiedInfo("sub-1", "fresh@example.com"))
	memStore := memory.New()
	svc := newOAuthService(t, memStore,
		WithOAuth([]oauth.Provider{google}, &raceIdentities{OAuthIdentityStore: memStore}, memStore, OAuthConfig{}))

	winner := &entity.User{ID: "winner", Email: "winner@example.com"}
	require.NoError(t, memStore.Create(ctx, winner))
	require.NoError(t, memStore.SaveOAuthIdentity(ctx, &entity.OAuthIdentity{
		ID: "id-1", UserID: winner.ID, Provider: entity.ProviderTypeGoogle, ExternalID: "sub-1",
	}))

	res, err := svc.OAuthCallback(ctx, startFlow(t, svc))
	require.NoError(t, err)
	assert.Equal(t, winner.ID, res.UserID)
	assert.False(t, res.IsNewUser)

	// No user is left behind for the lost race.
	_, err = memStore.GetByEmail(ctx, "fresh@example.com")
	assert.True(t, errors.Is(err, store.ErrUserNotFound), "the losing sign-in stores no user, got: %v", err)
}

// raceUsers hides an existing user from the first email lookup, as if a
// concurrent registration took the email in between.
type raceUsers struct {
	*memory.Store
	lookups int
}

func (r *raceUsers) GetByEmail(ctx context.Context, email string) (*entity.User, error) {
	r.lookups++
	if r.lookups == 1 {
		return nil, store.ErrUserNotFound
	}
	return r.Store.GetByEmail(ctx, email)
}

func TestOAuth_ConcurrentRegistration(t *testing.T) {
	ctx := context.Background()
	memStore := memory.New()
	users := &raceUsers{Store: memStore}
	registered := &entity.User{ID: "registered", Email: "user@example.com"}
	require.NoError(t, memStore.Create(ctx, registered))

	google := newFakeGoogle(verifiedInfo("sub-1", "user@example.com"))
	issuer, err := token.New()
	require.NoError(t, err)
	svc := NewService(memStore, users, issuer, []Provider{&mockProvider{}},
		WithOAuth([]oauth.Provider{google}, memStore, memStore, OAuthConfig{}))

	res, err := svc.OAuthCallback(ctx, startFlow(t, svc))
	require.NoError(t, err)
	assert.Equal(t, registered.ID, res.UserID)
	assert.False(t, res.IsNewUser)
}

// hookIdentities hides the first identity lookup and runs onCreate in place
// of the first atomic user+identity create, so a test can stage what a
// concurrent flow did meanwhile.
type hookIdentities struct {
	*memory.Store
	onCreate func(ctx context.Context, user *entity.User, identity *entity.OAuthIdentity) error
	lookups  int
	creates  int
}

func (h *hookIdentities) GetOAuthIdentity(ctx context.Context, provider, externalID string) (*entity.OAuthIdentity, error) {
	h.lookups++
	if h.lookups == 1 {
		return nil, store.ErrOAuthIdentityNotFound
	}
	return h.Store.GetOAuthIdentity(ctx, provider, externalID)
}

func (h *hookIdentities) CreateUserWithOAuthIdentity(ctx context.Context, user *entity.User, identity *entity.OAuthIdentity) error {
	h.creates++
	if h.creates == 1 {
		return h.onCreate(ctx, user, identity)
	}
	return h.Store.CreateUserWithOAuthIdentity(ctx, user, identity)
}

func TestOAuth_CreateConflict(t *testing.T) {
	errCreate := errors.New("create failed")
	tests := []struct {
		name string
		// onCreate stages the concurrent flow and returns the winner's ID.
		onCreate   func(t *testing.T, m *memory.Store, winner *string) func(context.Context, *entity.User, *entity.OAuthIdentity) error
		wantErr    error
		wantWinner bool
		// wantFresh: an account with the sign-in's email exists afterwards.
		wantFresh bool
	}{
		{
			// Two flows for one provider account: the other one created the
			// account with its link first. This flow signs into it.
			name: "same account created by a concurrent sign-in",
			onCreate: func(t *testing.T, m *memory.Store, winner *string) func(context.Context, *entity.User, *entity.OAuthIdentity) error {
				return func(ctx context.Context, u *entity.User, id *entity.OAuthIdentity) error {
					other, otherID := *u, *id
					other.ID, otherID.ID, otherID.UserID = "winner", "winner-link", "winner"
					require.NoError(t, m.CreateUserWithOAuthIdentity(ctx, &other, &otherID))
					*winner = other.ID
					return m.CreateUserWithOAuthIdentity(ctx, u, id)
				}
			},
			wantWinner: true,
			wantFresh:  true,
		},
		{
			name: "provider account linked to another user first",
			onCreate: func(t *testing.T, m *memory.Store, winner *string) func(context.Context, *entity.User, *entity.OAuthIdentity) error {
				return func(ctx context.Context, u *entity.User, id *entity.OAuthIdentity) error {
					require.NoError(t, m.Create(ctx, &entity.User{ID: "winner", Email: "winner@example.com"}))
					linked := *id
					linked.ID, linked.UserID = "winner-link", "winner"
					require.NoError(t, m.SaveOAuthIdentity(ctx, &linked))
					*winner = "winner"
					return m.CreateUserWithOAuthIdentity(ctx, u, id)
				}
			},
			wantWinner: true,
		},
		{
			name: "create fails",
			onCreate: func(*testing.T, *memory.Store, *string) func(context.Context, *entity.User, *entity.OAuthIdentity) error {
				return func(context.Context, *entity.User, *entity.OAuthIdentity) error { return errCreate }
			},
			wantErr: errCreate,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			memStore := memory.New()
			var winner string
			identities := &hookIdentities{Store: memStore, onCreate: tt.onCreate(t, memStore, &winner)}
			google := newFakeGoogle(verifiedInfo("sub-1", "fresh@example.com"))
			svc := newOAuthService(t, memStore, WithOAuth([]oauth.Provider{google}, identities, memStore, OAuthConfig{}))

			res, err := svc.OAuthCallback(ctx, startFlow(t, svc))
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
				assert.False(t, res.IsNewUser, "the concurrent flow created the account")
				assert.False(t, res.Linked)
				if tt.wantWinner {
					assert.Equal(t, winner, res.UserID)
				}
			}

			_, err = memStore.GetByEmail(ctx, "fresh@example.com")
			if tt.wantFresh {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, store.ErrUserNotFound, "no user without its link")
			}
		})
	}
}

// failingClaim fails every link to an existing account.
type failingClaim struct{ *memory.Store }

func (failingClaim) ClaimAccountWithOAuthIdentity(context.Context, *entity.OAuthIdentity) (*time.Time, error) {
	return nil, errors.New("db down")
}

func TestOAuth_AutoLinkFails(t *testing.T) {
	ctx := context.Background()
	memStore := memory.New()
	google := newFakeGoogle(verifiedInfo("sub-1", "user@example.com"))
	svc := newOAuthService(t, memStore,
		WithOAuth([]oauth.Provider{google}, failingClaim{memStore}, memStore, OAuthConfig{}))
	require.NoError(t, memStore.Create(ctx, &entity.User{ID: "u1", Email: "user@example.com"}))
	require.NoError(t, memStore.SavePasswordHash(ctx, "u1", "hash"))

	_, err := svc.OAuthCallback(ctx, startFlow(t, svc))
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrOAuthAccountHasPassword)

	_, err = memStore.GetOAuthIdentity(ctx, entity.ProviderTypeGoogle, "sub-1")
	assert.ErrorIs(t, err, store.ErrOAuthIdentityNotFound, "a failed claim does not link")
	_, err = memStore.GetPasswordHash(ctx, "u1")
	assert.NoError(t, err, "a failed claim keeps the password")
}

// failingLink fails every attempt to store an identity link and counts user
// deletions, which a concurrent link to the deleted user would lose.
type failingLink struct {
	*memory.Store
	deletes int
}

var errLinkFailed = errors.New("link failed")

func (f *failingLink) SaveOAuthIdentity(context.Context, *entity.OAuthIdentity) error {
	return errLinkFailed
}

func (f *failingLink) CreateUserWithOAuthIdentity(context.Context, *entity.User, *entity.OAuthIdentity) error {
	return errLinkFailed
}

func (f *failingLink) Delete(ctx context.Context, id string) error {
	f.deletes++
	return f.Store.Delete(ctx, id)
}

func TestOAuth_FailedLinkLeavesNoUser(t *testing.T) {
	ctx := context.Background()
	memStore := memory.New()
	stores := &failingLink{Store: memStore}
	google := newFakeGoogle(verifiedInfo("sub-1", "fresh@example.com"))
	issuer, err := token.New()
	require.NoError(t, err)
	svc := NewService(memStore, stores, issuer, []Provider{&mockProvider{}},
		WithOAuth([]oauth.Provider{google}, stores, memStore, OAuthConfig{}))

	_, err = svc.OAuthCallback(ctx, startFlow(t, svc))
	require.ErrorIs(t, err, errLinkFailed)

	_, err = memStore.GetByEmail(ctx, "fresh@example.com")
	assert.ErrorIs(t, err, store.ErrUserNotFound, "no user without its link")
	// A compensating delete races concurrent links to the same user and
	// cascades over them; the user must never exist without its link instead.
	assert.Zero(t, stores.deletes, "no compensating delete")
}
