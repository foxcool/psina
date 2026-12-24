package auth

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	authv1 "github.com/foxcool/psina/api/auth/v1"
	"github.com/foxcool/psina/entity"
	"github.com/foxcool/psina/provider/oauth"
	"github.com/foxcool/psina/provider/wallet/evm/evmtest"
	"github.com/foxcool/psina/store/memory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// assertRegistrationClosed checks the one answer every refused sign-up gets.
func assertRegistrationClosed(t *testing.T, err error) {
	t.Helper()
	var cerr *connect.Error
	require.ErrorAs(t, err, &cerr)
	assert.Equal(t, connect.CodePermissionDenied, cerr.Code())
	assert.Equal(t, ErrRegistrationClosed.Error(), cerr.Message())
}

func TestClosedRegistration_Register(t *testing.T) {
	memStore := memory.New()
	svc := newOAuthService(t, memStore, WithClosedRegistration())
	client, sink := serveAudited(t, svc)

	// Invalid input gets the same answer: nothing is validated or looked up.
	for _, req := range []*authv1.RegisterRequest{
		{Email: "new@example.com", Password: "SecurePassword123!"},
		{Email: "not-an-email", Password: "SecurePassword123!"},
		{Email: "new@example.com", Password: "x"},
	} {
		_, err := client.Register(context.Background(), withUA(req))
		assertRegistrationClosed(t, err)
	}
	recs := sink.records(t)
	require.Len(t, recs, 3)
	for _, rec := range recs {
		assert.Equal(t, reasonRegistrationClosed, requireAuditEvent(t, rec, auditEventRegister, auditResultFailure)["reason"])
	}
}

// The client cannot tell an email without an account from one whose account
// refuses the link; the audit log can.
func TestClosedRegistration_OAuth(t *testing.T) {
	ctx := context.Background()
	const email = "user@example.com"
	tests := []struct {
		name       string
		cfg        OAuthConfig
		seed       func(t *testing.T, s *memory.Store)
		wantReason string // "" = signed in
		wantUser   bool
	}{
		{name: "no account", wantReason: reasonRegistrationClosed},
		{
			name: "account exists, linking off", cfg: OAuthConfig{DisableAutoLinkEmail: true},
			seed: func(t *testing.T, s *memory.Store) {
				require.NoError(t, s.Create(ctx, &entity.User{ID: "u", Email: email}))
			},
			wantReason: "link_disabled", wantUser: true,
		},
		{
			name: "account exists with password and identity",
			seed: func(t *testing.T, s *memory.Store) {
				require.NoError(t, s.CreateUserWithPassword(ctx, &entity.User{ID: "u", Email: email}, "hash"))
				require.NoError(t, s.SaveOAuthIdentity(ctx, &entity.OAuthIdentity{
					ID: "gh", UserID: "u", Provider: entity.ProviderTypeGitHub, ExternalID: "42",
				}))
			},
			wantReason: "account_has_password", wantUser: true,
		},
		{
			name: "account created by the operator is linked",
			seed: func(t *testing.T, s *memory.Store) {
				require.NoError(t, s.Create(ctx, &entity.User{ID: "u", Email: email}))
			},
			wantUser: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			memStore := memory.New()
			if tt.seed != nil {
				tt.seed(t, memStore)
			}
			google := newFakeGoogle(verifiedInfo("sub-1", email))
			svc := newOAuthService(t, memStore,
				WithOAuth([]oauth.Provider{google}, memStore, memStore, tt.cfg), WithClosedRegistration())
			client, sink := serveAudited(t, svc)

			resp, _, err := auditOAuthSignIn(t, client)
			recs := sink.records(t)
			last := recs[len(recs)-1]
			if tt.wantReason == "" {
				require.NoError(t, err)
				assert.Equal(t, "u", resp.Msg.UserId)
				assert.False(t, resp.Msg.IsNewUser)
				return
			}
			assertRegistrationClosed(t, err)
			rec := requireAuditEvent(t, last, auditEventOAuthSignIn, auditResultFailure)
			assert.Equal(t, tt.wantReason, rec["reason"])
			if !tt.wantUser {
				assert.NotContains(t, rec, "user_id")
				_, err := memStore.GetByEmail(ctx, email)
				assert.Error(t, err, "no user is created")
			}
		})
	}
}

func TestClosedRegistration_Wallet(t *testing.T) {
	ctx := context.Background()
	svc, _ := setupWalletService(t, WithClosedRegistration())
	client, sink := serveAudited(t, svc)
	signer := newTestSigner(t, evmtest.Key0)

	ch, err := client.GetChallenge(ctx, withUA(&authv1.GetChallengeRequest{Chain: "ethereum", Address: signer.Address}))
	require.NoError(t, err)
	msg := &authv1.AuthenticateWalletRequest{Chain: "ethereum", Address: signer.Address, Nonce: ch.Msg.Nonce, Signature: "0xbad"}

	// Without the wallet's signature the answer says nothing about accounts.
	_, err = client.AuthenticateWallet(ctx, withUA(msg))
	assert.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))

	msg.Signature = signer.Sign(ch.Msg.Message)
	_, err = client.AuthenticateWallet(ctx, withUA(msg))
	assertRegistrationClosed(t, err)
	recs := sink.records(t)
	require.Len(t, recs, 2)
	assert.Equal(t, reasonRegistrationClosed, requireAuditEvent(t, recs[1], auditEventWalletSignIn, auditResultFailure)["reason"])
}
