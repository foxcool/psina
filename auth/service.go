package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/foxcool/psina/entity"
	"github.com/foxcool/psina/provider/oauth"
	"github.com/foxcool/psina/provider/wallet"
	"github.com/foxcool/psina/store"
	"github.com/foxcool/psina/token"
	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
)

// Ensure token.Issuer implements TokenIssuer interface.
var _ TokenIssuer = (*token.Issuer)(nil)

// Service errors.
var (
	ErrUserNotFound       = errors.New("user not found")
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrUserExists         = errors.New("user already exists")
	// ErrTokenRevoked is a refresh with a token that was never rotated but
	// whose session ended (logout, reuse revocation): a client retrying after
	// the session ended elsewhere, not a replay. Wrapped with
	// ErrInvalidCredentials.
	ErrTokenRevoked = errors.New("refresh token revoked")
	ErrTokenExpired = errors.New("token expired") // refresh token or PAT
	ErrTokenReuse   = errors.New("refresh token reuse detected")
	// ErrSessionEnded is a refresh whose token was rotated legitimately but
	// whose session ended (logout, reuse revocation) before the successor was
	// saved. Wrapped with ErrInvalidCredentials; unlike ErrTokenReuse it is no
	// sign of a replayed token.
	ErrSessionEnded          = errors.New("session ended during refresh")
	ErrPATNotFound           = errors.New("personal access token not found")
	ErrPATDisabled           = errors.New("personal access tokens are disabled")
	ErrPATLimitReached       = errors.New("personal access token limit reached")
	ErrPATNameRequired       = errors.New("personal access token name is required")
	ErrPATNameTooLong        = errors.New("personal access token name is too long")
	ErrPATExpiryInvalid      = errors.New("personal access token expiry is invalid")
	ErrProviderNotConfigured = errors.New("no provider configured for request")
	// ErrRegistrationClosed refuses to create a user (WithClosedRegistration).
	// Register returns it before looking anything up, so it does not tell
	// whether the email is taken.
	ErrRegistrationClosed = errors.New("registration is closed")
)

// PAT defaults (applied by WithPAT for zero-value PATConfig fields).
const (
	DefaultPATMaxPerUser    = 50
	DefaultPATTouchInterval = time.Minute
	maxPATNameLength        = 100
)

// PATConfig tunes personal access token behavior.
type PATConfig struct {
	// MaxPerUser limits how many PATs a user may hold. 0 = default, -1 = unlimited.
	MaxPerUser int
	// MaxTTL caps the lifetime of a new PAT. 0 = unlimited.
	MaxTTL time.Duration
	// TouchInterval throttles last-used updates on Verify.
	// 0 = default, -1 = update on every verification.
	TouchInterval time.Duration
}

// TokenReuseError contains user context for security logging.
type TokenReuseError struct {
	UserID string
}

func (e *TokenReuseError) Error() string {
	return "refresh token reuse detected"
}

// Is matches ErrTokenReuse, and ErrInvalidCredentials like every other
// rejection, so callers need one sentinel to tell rejections from outages.
func (e *TokenReuseError) Is(target error) bool {
	return target == ErrTokenReuse || target == ErrInvalidCredentials
}

// Service orchestrates authentication operations.
type Service struct {
	// providers is keyed by Provider.Type(); wallet/oauth RPCs dispatch through it.
	providers map[string]Provider
	// localProvider handles the password Register/Login path; nil if not registered.
	localProvider Provider

	tokenStore TokenStore
	userStore  UserStore
	issuer     TokenIssuer

	// PAT support is optional; nil patStore means the feature is disabled.
	patStore  PATStore
	patConfig PATConfig

	// OAuth support is optional; nil oauthProviders means the feature is disabled.
	// Kept apart from providers: a different interface (oauth.Provider).
	oauthProviders  map[string]oauth.Provider
	oauthIdentities OAuthIdentityStore
	challenges      ChallengeStore
	oauthConfig     OAuthConfig

	// Wallet sign-in is optional; nil walletProviders means it is disabled.
	walletProviders  *wallet.Dispatcher
	walletIdentities WalletIdentityStore
	walletChallenges ChallengeStore
	walletConfig     WalletConfig

	// registrationClosed stops every sign-up path; see WithClosedRegistration.
	registrationClosed bool

	refreshReuseLeeway time.Duration
	now                func() time.Time
	// sleep waits d on the clock now reads (waitPastSecond); tests with a
	// fake clock replace it so waiting advances that clock.
	sleep func(ctx context.Context, d time.Duration) error
}

// DefaultRefreshReuseLeeway is how long a just-rotated refresh token may be
// presented again without tripping reuse detection.
const DefaultRefreshReuseLeeway = 10 * time.Second

// ServiceOption configures the Service.
type ServiceOption func(*Service)

// WithPAT enables personal access tokens. Zero-value config fields fall back
// to defaults (DefaultPATMaxPerUser, DefaultPATTouchInterval, unlimited TTL).
func WithPAT(store PATStore, cfg PATConfig) ServiceOption {
	if cfg.MaxPerUser == 0 {
		cfg.MaxPerUser = DefaultPATMaxPerUser
	}
	if cfg.TouchInterval == 0 {
		cfg.TouchInterval = DefaultPATTouchInterval
	}
	return func(s *Service) {
		s.patStore = store
		s.patConfig = cfg
	}
}

// WithRefreshReuseLeeway sets how long after a rotation the same refresh token
// still yields a new pair instead of revoking the family. It absorbs duplicate
// refreshes from one client (two tabs, a retried request); the price is that a
// stolen token replayed inside the window is not detected. 0 = strict: every
// replay revokes the family. Negative values are treated as 0.
func WithRefreshReuseLeeway(d time.Duration) ServiceOption {
	return func(s *Service) {
		s.refreshReuseLeeway = max(d, 0)
	}
}

// WithClosedRegistration stops the service from creating users: Register and a
// first OAuth or wallet sign-in fail with ErrRegistrationClosed, while existing
// users sign in as before. A first OAuth sign-in still links to an existing
// account with the same verified email: that creates no user, and it is how an
// account the operator created in the store gets its owner. A custom Provider
// that creates users in Authenticate is not covered.
func WithClosedRegistration() ServiceOption {
	return func(s *Service) {
		s.registrationClosed = true
	}
}

// WithClock replaces time.Now as the service clock (tests). Every time-based
// decision reads it: refresh token rotation, expiry and reuse leeway, PAT
// creation, expiry and last-used throttling, OAuth state and wallet challenge
// lifetimes.
func WithClock(now func() time.Time) ServiceOption {
	return func(s *Service) {
		s.now = now
	}
}

// NewService creates a new authentication service. providers must contain at
// least one Provider; they are indexed by Type() into the registry. A duplicate
// Type() is a wiring bug and panics. The local provider, if present, serves the
// password Register/Login path.
func NewService(
	tokenStore TokenStore,
	userStore UserStore,
	issuer TokenIssuer,
	providers []Provider,
	opts ...ServiceOption,
) *Service {
	registry := make(map[string]Provider, len(providers))
	for _, p := range providers {
		if _, dup := registry[p.Type()]; dup {
			panic(fmt.Sprintf("auth: duplicate provider type %q", p.Type()))
		}
		registry[p.Type()] = p
	}

	s := &Service{
		providers:     registry,
		localProvider: registry[entity.ProviderTypeLocal],
		tokenStore:    tokenStore,
		userStore:     userStore,
		issuer:        issuer,

		refreshReuseLeeway: DefaultRefreshReuseLeeway,
		now:                time.Now,
		sleep:              sleepTimer,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// provider returns the registered provider for a type.
func (s *Service) provider(t string) (Provider, bool) {
	p, ok := s.providers[t]
	return p, ok
}

// RegisterResult contains registration result.
type RegisterResult struct {
	UserID    string
	Email     string
	TokenPair *entity.TokenPair
}

// Register creates a new user account and returns tokens.
func (s *Service) Register(ctx context.Context, email, password string) (*RegisterResult, error) {
	// Before any validation or lookup: the answer is the same for every input.
	if s.registrationClosed {
		return nil, ErrRegistrationClosed
	}

	// Normalize and validate email
	email, err := NormalizeEmail(email)
	if err != nil {
		return nil, fmt.Errorf("validate email: %w", err)
	}

	// Validate password
	if err := ValidatePassword(password); err != nil {
		return nil, fmt.Errorf("validate password: %w", err)
	}

	if s.localProvider == nil {
		return nil, ErrProviderNotConfigured
	}

	// Register with provider (creates user and stores credentials)
	req := &entity.RegisterRequest{
		Email:    email,
		Password: password,
	}
	identity, err := s.localProvider.Register(ctx, req)
	if errors.Is(err, store.ErrUserExists) {
		// Translate to the service sentinel the handler maps to AlreadyExists.
		return nil, fmt.Errorf("register: %w", ErrUserExists)
	}
	if err != nil {
		return nil, fmt.Errorf("register: %w", err)
	}

	// Issue tokens (new session, no parent; fresh users have no roles)
	tokenPair, err := s.issueTokens(ctx, identity.UserID, identity.Email, nil, "", s.now())
	if err != nil {
		return nil, &accountError{accountChange{userID: identity.UserID, created: true}, fmt.Errorf("issue tokens: %w", err)}
	}
	// A new account has no epoch yet.
	if err := s.refuseLoginAfterTakeover(ctx, identity.UserID, tokenPair, credentialEpoch{}); err != nil {
		return nil, &accountError{accountChange{userID: identity.UserID, created: true}, err}
	}

	return &RegisterResult{
		UserID:    identity.UserID,
		Email:     identity.Email,
		TokenPair: tokenPair,
	}, nil
}

// LoginResult contains login result.
type LoginResult struct {
	UserID    string
	Email     string
	TokenPair *entity.TokenPair
}

// Login authenticates a user and returns tokens.
func (s *Service) Login(ctx context.Context, email, password string) (*LoginResult, error) {
	if s.localProvider == nil {
		return nil, ErrProviderNotConfigured
	}

	// Normalize email (don't expose validation errors for security)
	email, err := NormalizeEmail(email)
	if err != nil {
		return nil, &CredentialsError{Reason: ReasonMalformedCredentials}
	}

	// Read before the password check; see refuseLoginAfterTakeover.
	before, err := s.loginEpoch(ctx, email)
	if err != nil {
		return nil, err
	}
	// The session starts when the password is checked.
	authAt := s.now()
	req := &entity.AuthRequest{
		Email:    email,
		Password: password,
	}
	identity, err := s.localProvider.Authenticate(ctx, req)
	if errors.Is(err, ErrInvalidCredentials) {
		// Only the audit reason leaves the service, never a provider's own text.
		var cerr *CredentialsError
		if errors.As(err, &cerr) {
			return nil, cerr
		}
		return nil, ErrInvalidCredentials
	}
	if err != nil {
		// A storage failure is not a wrong password: keep it out of the 401 path.
		return nil, fmt.Errorf("authenticate: %w", err)
	}

	// Load the user to pick up roles for the JWT
	user, err := s.userStore.GetByID(ctx, identity.UserID)
	if err != nil {
		return nil, &accountError{accountChange{userID: identity.UserID}, fmt.Errorf("get user: %w", err)}
	}

	// Issue tokens (new session, no parent)
	tokenPair, err := s.issueTokens(ctx, identity.UserID, identity.Email, user.Roles, "", authAt)
	if err != nil {
		return nil, &accountError{accountChange{userID: identity.UserID}, fmt.Errorf("issue tokens: %w", err)}
	}
	if err := s.refuseLoginAfterTakeover(ctx, identity.UserID, tokenPair, before); err != nil {
		return nil, err
	}

	return &LoginResult{
		UserID:    identity.UserID,
		Email:     identity.Email,
		TokenPair: tokenPair,
	}, nil
}

// Refresh exchanges a refresh token for a new token pair. Every rejection of
// the token wraps ErrInvalidCredentials; any other error is an infrastructure
// failure.
func (s *Service) Refresh(ctx context.Context, refreshToken string) (*entity.TokenPair, error) {
	hash := token.HashToken(refreshToken)
	now := s.now()

	// Rotation is a single atomic store operation: of concurrent refreshes with
	// the same token exactly one gets here with err == nil.
	rt, err := s.tokenStore.RotateRefreshToken(ctx, hash, now)
	switch {
	case err == nil:
	case errors.Is(err, store.ErrTokenNotFound):
		return nil, fmt.Errorf("%w: %w", ErrInvalidCredentials, err)
	case errors.Is(err, store.ErrTokenExpired):
		return nil, fmt.Errorf("%w: %w", ErrInvalidCredentials, ErrTokenExpired)
	case errors.Is(err, store.ErrTokenRevoked):
		dup, err := s.isDuplicateRefresh(ctx, rt, now)
		if err != nil {
			return nil, err
		}
		if !dup {
			// Only rotation stamps RotatedAt; a token without it was revoked
			// with its whole session, so presenting it again is no replay.
			if rt.RotatedAt == nil {
				return nil, s.refuseRevoked(ctx, rt)
			}
			return nil, s.revokeReusedFamily(ctx, rt)
		}
		// The accepted cost of the leeway is that a replay here goes undetected;
		// log it so it is at least observable.
		slog.InfoContext(ctx, "duplicate refresh within reuse leeway",
			"user_id", rt.UserID, "since_rotation", now.Sub(*rt.RotatedAt))
	default:
		return nil, fmt.Errorf("rotate refresh token: %w", err)
	}

	user, err := s.userStore.GetByID(ctx, rt.UserID)
	if errors.Is(err, store.ErrUserNotFound) {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCredentials, err)
	}
	if err != nil {
		return nil, &accountError{accountChange{userID: rt.UserID}, fmt.Errorf("get user: %w", err)}
	}
	// A session that began before the epoch belongs to the dropped password's holder.
	if epochOf(user).sessionStale(rt.CreatedAt) {
		if err := s.tokenStore.RevokeTokens(ctx, familyRoot(rt)); err != nil {
			slog.ErrorContext(ctx, "revoke pre-takeover refresh token family", "user_id", rt.UserID, "error", err)
		}
		return nil, &accountError{accountChange{userID: rt.UserID}, errSessionEnded}
	}

	// Rotation and saving the successor are separate steps; a logout or reuse
	// revocation landing between them ends the session first, and the store
	// then refuses the successor (SaveRefreshToken contract). This token was
	// not replayed, so it is not reported as reuse.
	pair, err := s.issueTokens(ctx, user.ID, user.Email, user.Roles, familyRoot(rt), now)
	if errors.Is(err, store.ErrTokenRevoked) {
		return nil, &accountError{accountChange{userID: rt.UserID}, errSessionEnded}
	}
	if err != nil {
		return nil, &accountError{accountChange{userID: rt.UserID}, err}
	}
	return pair, nil
}

// isDuplicateRefresh reports whether a replay of an already revoked token is a
// duplicate of a legitimate refresh rather than reuse. All must hold: the token
// is not expired, was revoked by rotation (not logout), within the leeway, it
// is the family's most recent rotation (the client has not moved on to its
// successor; ties count as latest), and the session has not ended.
func (s *Service) isDuplicateRefresh(ctx context.Context, rt *entity.RefreshToken, now time.Time) (bool, error) {
	// An expired token gets no grace even if it was rotated moments ago.
	if s.refreshReuseLeeway == 0 || rt.RotatedAt == nil || !rt.ExpiresAt.After(now) {
		return false, nil
	}
	// Concurrent callers read the clock independently, so now may slightly
	// precede the winner's RotatedAt. Bound that side too: a replica with a
	// fast clock must not stretch the window.
	since := now.Sub(*rt.RotatedAt)
	if since > s.refreshReuseLeeway || since < -s.refreshReuseLeeway {
		return false, nil
	}
	family, err := s.tokenStore.GetRefreshFamily(ctx, familyRoot(rt))
	if err != nil {
		return false, fmt.Errorf("get refresh family: %w", err)
	}
	if family.SessionEnded || family.LastRotatedAt == nil {
		return false, nil
	}
	return !rt.RotatedAt.Before(*family.LastRotatedAt), nil
}

// revokeReusedFamily ends the session a replayed token belongs to.
func (s *Service) revokeReusedFamily(ctx context.Context, rt *entity.RefreshToken) error {
	if err := s.tokenStore.RevokeTokens(ctx, familyRoot(rt)); err != nil {
		// The replay is refused either way, so the error is not returned; but a
		// family that survived reuse detection stays usable and must be visible.
		slog.ErrorContext(ctx, "revoke reused refresh token family", "user_id", rt.UserID, "error", err)
	}
	return &TokenReuseError{UserID: rt.UserID}
}

// refuseRevoked refuses a token that was revoked without being rotated. A
// logout or reuse revocation has already ended its family, so a retry writes
// nothing. A library caller may have revoked this token alone (RevokeTokens on
// a child), leaving the session open: then the family is ended here. The root
// row decides, as in SaveRefreshToken; RefreshFamily.SessionEnded cannot,
// since an ended child sets it too.
func (s *Service) refuseRevoked(ctx context.Context, rt *entity.RefreshToken) error {
	root := familyRoot(rt)
	if r, err := s.tokenStore.GetRefreshToken(ctx, root); err != nil || r.EndedAt == nil {
		if err := s.tokenStore.RevokeTokens(ctx, root); err != nil {
			slog.ErrorContext(ctx, "revoke refresh token family", "user_id", rt.UserID, "error", err)
		}
	}
	return &accountError{accountChange{userID: rt.UserID}, fmt.Errorf("%w: %w", ErrInvalidCredentials, ErrTokenRevoked)}
}

// familyRoot returns the hash every token of rt's family uses as parent.
func familyRoot(rt *entity.RefreshToken) string {
	if rt.Parent == "" {
		return rt.Hash
	}
	return rt.Parent
}

// Logout ends the session: it revokes the whole family of the token, not just
// the token itself, so siblings minted within the reuse leeway end with it.
// An unknown token is not an error.
func (s *Service) Logout(ctx context.Context, refreshToken string) error {
	_, err := s.logout(ctx, refreshToken)
	return err
}

// logout is Logout that also returns the account the token belongs to, for
// the audit record; "" when the token is unknown.
func (s *Service) logout(ctx context.Context, refreshToken string) (string, error) {
	rt, err := s.tokenStore.GetRefreshToken(ctx, token.HashToken(refreshToken))
	if errors.Is(err, store.ErrTokenNotFound) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("get refresh token: %w", err)
	}
	return rt.UserID, s.tokenStore.RevokeTokens(ctx, familyRoot(rt))
}

// Verify validates a credential and returns claims. It accepts both short-lived
// access JWTs and opaque personal access tokens (distinguished by prefix).
// Every rejection of the credential wraps ErrInvalidCredentials; any other
// error is an infrastructure failure, not a bad token.
func (s *Service) Verify(ctx context.Context, accessToken string) (*entity.Claims, error) {
	if strings.HasPrefix(accessToken, token.PATPrefix) {
		return s.verifyPAT(ctx, accessToken)
	}
	claims, err := s.issuer.ParseToken(accessToken)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCredentials, err)
	}
	return claims, nil
}

// verifyPAT validates an opaque personal access token via DB lookup.
func (s *Service) verifyPAT(ctx context.Context, accessToken string) (*entity.Claims, error) {
	if s.patStore == nil {
		return nil, ErrInvalidCredentials
	}

	pat, err := s.patStore.GetPAT(ctx, token.HashToken(accessToken))
	if errors.Is(err, store.ErrTokenNotFound) {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCredentials, err)
	}
	if err != nil {
		return nil, fmt.Errorf("get pat: %w", err)
	}

	now := s.now()
	if pat.ExpiresAt != nil && now.After(*pat.ExpiresAt) {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCredentials, ErrTokenExpired)
	}

	user, err := s.userStore.GetByID(ctx, pat.UserID)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			return nil, ErrInvalidCredentials
		}
		return nil, fmt.Errorf("get user: %w", err)
	}

	// Best-effort, throttled last-used tracking; never fail verification on it.
	if s.patConfig.TouchInterval < 0 ||
		pat.LastUsedAt == nil ||
		now.Sub(*pat.LastUsedAt) >= s.patConfig.TouchInterval {
		_ = s.patStore.TouchPAT(ctx, pat.Hash, now)
	}

	return &entity.Claims{
		UserID: user.ID,
		Email:  user.Email,
		Roles:  user.Roles,
		Issuer: token.JWTIssuer,
	}, nil
}

// PATResult is a created personal access token. Plaintext is present only at
// creation time and is never persisted.
type PATResult struct {
	Plaintext string
	Token     *entity.PersonalAccessToken
}

// CreatePAT mints a personal access token for a user.
func (s *Service) CreatePAT(ctx context.Context, userID, name string, scopes []string, expiresAt *time.Time) (*PATResult, error) {
	if s.patStore == nil {
		return nil, ErrPATDisabled
	}

	name = strings.TrimSpace(name)
	if name == "" {
		return nil, ErrPATNameRequired
	}
	if len(name) > maxPATNameLength {
		return nil, ErrPATNameTooLong
	}

	now := s.now()
	if expiresAt != nil {
		if !expiresAt.After(now) {
			return nil, fmt.Errorf("%w: expiry is in the past", ErrPATExpiryInvalid)
		}
		if s.patConfig.MaxTTL > 0 && expiresAt.Sub(now) > s.patConfig.MaxTTL {
			return nil, fmt.Errorf("%w: expiry exceeds max ttl %s", ErrPATExpiryInvalid, s.patConfig.MaxTTL)
		}
	} else if s.patConfig.MaxTTL > 0 {
		return nil, fmt.Errorf("%w: expiry is required (max ttl %s)", ErrPATExpiryInvalid, s.patConfig.MaxTTL)
	}

	plaintext, hash, err := token.GeneratePAT()
	if err != nil {
		return nil, fmt.Errorf("generate pat: %w", err)
	}

	pat := &entity.PersonalAccessToken{
		ID:        uuid.NewString(),
		Hash:      hash,
		UserID:    userID,
		Name:      name,
		Scopes:    scopes,
		ExpiresAt: expiresAt,
		CreatedAt: now,
	}
	// The cap is checked by the store, atomically with the insert: counting
	// here first would let parallel creates all pass at limit-1.
	if s.patConfig.MaxPerUser > 0 {
		err = s.patStore.SavePATLimited(ctx, pat, s.patConfig.MaxPerUser, now)
	} else {
		err = s.patStore.SavePAT(ctx, pat)
	}
	if errors.Is(err, store.ErrPATLimitReached) {
		return nil, ErrPATLimitReached
	}
	if err != nil {
		return nil, fmt.Errorf("save pat: %w", err)
	}

	return &PATResult{Plaintext: plaintext, Token: pat}, nil
}

// ListPATs returns a user's personal access tokens (metadata only, no secrets).
func (s *Service) ListPATs(ctx context.Context, userID string) ([]*entity.PersonalAccessToken, error) {
	if s.patStore == nil {
		return nil, ErrPATDisabled
	}
	return s.patStore.ListPATs(ctx, userID)
}

// RevokePAT deletes a personal access token (by its UUID) owned by the user.
func (s *Service) RevokePAT(ctx context.Context, userID, id string) error {
	_, err := s.revokePAT(ctx, userID, id)
	return err
}

// revokePAT is RevokePAT that also returns the revoked token's metadata, for
// the audit record.
func (s *Service) revokePAT(ctx context.Context, userID, id string) (*entity.PersonalAccessToken, error) {
	if s.patStore == nil {
		return nil, ErrPATDisabled
	}
	// IDs are UUIDs; anything else cannot exist, and passing it on would make
	// Postgres fail the uuid cast (a 500) instead of answering not found.
	// uuid.Parse also accepts spellings the stores do not: pgx refuses urn and
	// braced forms, and the memory store compares ids as strings. Both get the
	// canonical form.
	parsed, err := uuid.Parse(id)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrPATNotFound, id)
	}
	canonical := parsed.String()

	revoked, err := s.patStore.DeletePAT(ctx, userID, canonical)
	if errors.Is(err, store.ErrTokenNotFound) {
		return nil, fmt.Errorf("%w: %s", ErrPATNotFound, id)
	}
	if err != nil {
		return nil, err
	}
	return revoked, nil
}

// JWKS returns the JSON Web Key Set for public key verification.
func (s *Service) JWKS() *jose.JSONWebKeySet {
	return s.issuer.JWKS()
}

// issueTokens generates tokens and saves refresh token to store.
// parent is empty for new sessions, or contains the family root hash for refreshed tokens.
// start is when the credential behind the new refresh token was checked: the
// password or provider sign-in for a new session, the presented refresh token
// for a successor. The token is created at start and lives RefreshTokenTTL
// from it; Refresh refuses one whose start does not follow the account's
// credential epoch (credentialEpoch.sessionStale).
func (s *Service) issueTokens(ctx context.Context, userID, email string, roles []string, parent string, start time.Time) (*entity.TokenPair, error) {
	tokenPair, refreshHash, err := s.issuer.GenerateTokens(userID, email, roles)
	if err != nil {
		return nil, fmt.Errorf("generate tokens: %w", err)
	}

	rt := &entity.RefreshToken{
		Hash:      refreshHash,
		UserID:    userID,
		Parent:    parent,
		ExpiresAt: start.Add(token.RefreshTokenTTL),
		CreatedAt: start,
		Revoked:   false,
	}
	if err := s.tokenStore.SaveRefreshToken(ctx, rt); err != nil {
		return nil, fmt.Errorf("save refresh token: %w", err)
	}

	return tokenPair, nil
}
