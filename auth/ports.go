package auth

import (
	"context"
	"time"

	"github.com/foxcool/psina/entity"
	"github.com/go-jose/go-jose/v4"
)

// Provider authenticates users via a specific method (local, passkey, wallet, etc.).
type Provider interface {
	// Type returns the provider type identifier.
	Type() string

	// Authenticate verifies credentials and returns an authenticated identity.
	// Rejected credentials must be reported as ErrInvalidCredentials; any other
	// error is treated as an infrastructure failure, not a wrong password.
	// Return a *CredentialsError to tell the audit log why.
	Authenticate(ctx context.Context, req *entity.AuthRequest) (*entity.Identity, error)

	// Register creates a new user account and returns the identity.
	Register(ctx context.Context, req *entity.RegisterRequest) (*entity.Identity, error)
}

// UserStore handles user persistence. Password hashes, refresh tokens, PATs,
// OAuth and wallet identities belong to a user: writing one for a missing user
// fails with store.ErrUserNotFound.
type UserStore interface {
	// Create persists a new user.
	Create(ctx context.Context, user *entity.User) error

	// GetByID retrieves a user by ID.
	GetByID(ctx context.Context, id string) (*entity.User, error)

	// GetByEmail retrieves a user by email address.
	GetByEmail(ctx context.Context, email string) (*entity.User, error)

	// Delete removes a user by ID together with everything it owns: password
	// hash, refresh tokens, PATs, OAuth and wallet identities.
	Delete(ctx context.Context, id string) error
}

// TokenStore handles refresh token persistence.
type TokenStore interface {
	// SaveRefreshToken persists a refresh token. A token whose Parent (family
	// root) has been revoked by RevokeTokens, or no longer exists, is refused
	// with store.ErrTokenRevoked, atomically with respect to that revocation.
	// The root row anchors the session: never delete the root of a family
	// that still has live members (e.g. in an expiry cleanup — the root
	// expires before its successors).
	//
	// Saving a root (a new session) also reclaims whole families in which
	// every member expired at least store.RefreshSweepGrace ago, without a
	// scheduled job. It does not bound a family that keeps refreshing: that
	// keeps all its rotated members. A family with any member not past the
	// grace is kept in full, ended or not: until a rotated or logged-out
	// token expires, its replay must still be recognised as reuse rather
	// than as an unknown token, and a refresh in flight must still be able
	// to save its successor.
	SaveRefreshToken(ctx context.Context, token *entity.RefreshToken) error

	// GetRefreshToken retrieves a refresh token by its hash.
	GetRefreshToken(ctx context.Context, hash string) (*entity.RefreshToken, error)

	// RevokeTokens revokes the token with this hash and every token whose
	// parent it is, stamping EndedAt. Pass the family root to end a session:
	// SaveRefreshToken checks only the root, so revoking a child alone does
	// not stop new successors from joining.
	// Query: WHERE hash = $1 OR parent = $1
	RevokeTokens(ctx context.Context, hash string) error

	// RotateRefreshToken atomically revokes a live token, stamps RotatedAt = now
	// and returns it. Of concurrent callers with the same hash exactly one wins;
	// losers, like any caller presenting an already revoked token, get
	// store.ErrTokenRevoked together with the token. An expired token yields
	// store.ErrTokenExpired with the token, a missing one store.ErrTokenNotFound.
	RotateRefreshToken(ctx context.Context, hash string, now time.Time) (*entity.RefreshToken, error)

	// GetRefreshFamily summarises the family rooted at root (the root token
	// itself plus every token whose parent is root).
	GetRefreshFamily(ctx context.Context, root string) (*entity.RefreshFamily, error)
}

// PATStore handles personal access token persistence.
type PATStore interface {
	// SavePAT persists a personal access token. A hash already stored is
	// refused with store.ErrPATExists.
	SavePAT(ctx context.Context, pat *entity.PersonalAccessToken) error

	// SavePATLimited is SavePAT with a per-user cap: it refuses the token with
	// store.ErrPATLimitReached when the user already holds limit tokens that
	// have not expired at now (expired means now is strictly after ExpiresAt,
	// as in verification). The count and the insert are atomic per user,
	// so parallel calls cannot overshoot limit. Callers pass limit > 0.
	// The user's expired tokens are deleted first: they free their slots, and
	// without pruning a short-lived token could be minted in a loop to grow
	// the table without bound.
	SavePATLimited(ctx context.Context, pat *entity.PersonalAccessToken, limit int, now time.Time) error

	// GetPAT retrieves a personal access token by its hash; a missing one is
	// store.ErrTokenNotFound.
	GetPAT(ctx context.Context, hash string) (*entity.PersonalAccessToken, error)

	// ListPATs returns all personal access tokens for a user, newest
	// (created_at DESC) first.
	ListPATs(ctx context.Context, userID string) ([]*entity.PersonalAccessToken, error)

	// DeletePAT removes a token by its UUID, scoped to its owner to prevent
	// cross-user deletion, and returns the deleted token. No such token for
	// this owner is store.ErrTokenNotFound.
	DeletePAT(ctx context.Context, userID, id string) (*entity.PersonalAccessToken, error)

	// TouchPAT records last-used time. Best-effort; callers may ignore the error.
	TouchPAT(ctx context.Context, hash string, t time.Time) error
}

// OAuthIdentityStore persists links between users and external OAuth accounts.
// Optional: wired only when an OAuth provider is enabled.
type OAuthIdentityStore interface {
	// SaveOAuthIdentity persists a new OAuth identity.
	SaveOAuthIdentity(ctx context.Context, identity *entity.OAuthIdentity) error

	// GetOAuthIdentity retrieves an identity by provider and external account id.
	// Returns store.ErrOAuthIdentityNotFound if none matches.
	GetOAuthIdentity(ctx context.Context, provider, externalID string) (*entity.OAuthIdentity, error)

	// CreateUserWithOAuthIdentity creates a user together with its first
	// identity link, atomically: on any error neither is stored. A user that
	// exists without its link would hold the email with no way to sign in, and
	// removing it afterwards would race links made to it meanwhile.
	// identity.UserID must be user.ID (store.ErrUserNotFound otherwise, checked
	// first). Returns store.ErrUserExists or store.ErrOAuthIdentityExists on a
	// conflict.
	CreateUserWithOAuthIdentity(ctx context.Context, user *entity.User, identity *entity.OAuthIdentity) error

	// ClaimAccountWithOAuthIdentity links identity to the account found by its
	// provider-verified email. Only an account without any OAuth or wallet
	// identity is linked: of concurrent claims of one account a single one
	// succeeds. A password it holds is dropped in the same transaction: deleted,
	// sessions ended, PATs deleted, CredentialsChangedAt set from the store's
	// clock after its locks and returned (nil: nothing was dropped). The rule
	// lives in the store because the check and the writes must be atomic.
	// Errors, checked in this order: store.ErrUserNotFound,
	// store.ErrOAuthIdentityExists, store.ErrUserHasIdentity; nothing changes.
	ClaimAccountWithOAuthIdentity(ctx context.Context, identity *entity.OAuthIdentity) (passwordDroppedAt *time.Time, err error)

	// ListOAuthIdentities returns all OAuth identities linked to a user,
	// newest (created_at DESC) first.
	ListOAuthIdentities(ctx context.Context, userID string) ([]*entity.OAuthIdentity, error)
}

// WalletIdentityStore persists links between users and blockchain wallets.
// Optional: wired only when the wallet provider is enabled.
type WalletIdentityStore interface {
	// SaveWalletIdentity persists a new wallet identity.
	SaveWalletIdentity(ctx context.Context, identity *entity.WalletIdentity) error

	// CreateUserWithWalletIdentity creates a user together with its first
	// wallet link, atomically: on any error neither is stored. A first
	// sign-in that loses the race for its wallet then leaves no user behind.
	// identity.UserID must be user.ID (store.ErrUserNotFound otherwise, checked
	// first). Returns store.ErrUserExists or store.ErrWalletIdentityExists on a
	// conflict.
	CreateUserWithWalletIdentity(ctx context.Context, user *entity.User, identity *entity.WalletIdentity) error

	// GetWalletIdentity retrieves an identity by chain and normalized address.
	// Returns store.ErrWalletIdentityNotFound if none matches.
	GetWalletIdentity(ctx context.Context, chain, address string) (*entity.WalletIdentity, error)

	// ListWalletIdentities returns all wallet identities linked to a user,
	// newest (created_at DESC) first.
	ListWalletIdentities(ctx context.Context, userID string) ([]*entity.WalletIdentity, error)
}

// ChallengeStore persists single-use, expiring challenges for wallet sign-in
// and OAuth CSRF state. Optional: wired only when wallet/OAuth is enabled.
type ChallengeStore interface {
	// SaveChallenge persists a challenge keyed by its nonce.
	SaveChallenge(ctx context.Context, challenge *entity.Challenge) error

	// GetChallenge retrieves a challenge by nonce. Returns
	// store.ErrChallengeNotFound if absent and store.ErrChallengeExpired once
	// ExpiresAt has passed.
	GetChallenge(ctx context.Context, nonce string) (*entity.Challenge, error)

	// DeleteChallenge removes a challenge by nonce. Used to enforce single-use
	// (delete before issuing tokens).
	DeleteChallenge(ctx context.Context, nonce string) error
}

// CredentialStore handles password hash persistence for local auth. It is a
// separate port so a deployment without local auth need not implement it,
// not a separate backend: it shares its database with UserStore, since
// CreateUserWithPassword creates the user and every hash belongs to one.
type CredentialStore interface {
	// CreateUserWithPassword creates a user together with its password hash,
	// atomically: on any error neither is stored. A user stored before its
	// hash is an account without a password, which an OAuth sign-in links
	// without a takeover; the hash saved next would then sit beside that link.
	// Returns store.ErrUserExists on an ID or email conflict.
	CreateUserWithPassword(ctx context.Context, user *entity.User, hash string) error

	// SavePasswordHash stores a password hash for a user.
	SavePasswordHash(ctx context.Context, userID, hash string) error

	// GetPasswordHash retrieves a password hash for a user.
	GetPasswordHash(ctx context.Context, userID string) (string, error)
}

// TokenIssuer handles JWT token operations.
type TokenIssuer interface {
	// GenerateTokens creates access and refresh tokens. Roles are embedded in
	// the access JWT as an opaque claim.
	// Returns: TokenPair, refresh token hash (for storage), error.
	GenerateTokens(userID, email string, roles []string) (*entity.TokenPair, string, error)

	// ParseToken validates an access token and returns claims.
	ParseToken(accessToken string) (*entity.Claims, error)

	// JWKS returns the JSON Web Key Set for public key verification.
	JWKS() *jose.JSONWebKeySet
}
