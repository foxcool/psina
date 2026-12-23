//go:build integration

package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/foxcool/psina/auth"
	"github.com/foxcool/psina/provider/local"
	"github.com/foxcool/psina/store/postgres"
	"github.com/foxcool/psina/testutil"
	"github.com/foxcool/psina/token"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The operator adds a user to a closed instance, who then signs in.
func TestIntegration_UserCreate(t *testing.T) {
	const password = "SecurePassword123!"
	ctx := context.Background()
	db, err := testutil.NewTestDB(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close(ctx) })
	devEnv(t) // for the JWT key only
	t.Setenv("PSINA_DB_URL", db.Pool.Config().ConnString())
	t.Setenv("PSINA_REGISTRATION_MODE", "closed")

	args := []string{"create", "--password-stdin", "friend@example.com"}
	var out bytes.Buffer
	require.NoError(t, runUser(ctx, args, strings.NewReader(password+"\n"), &out))

	store := postgres.New(db.Pool)
	issuer, err := token.New()
	require.NoError(t, err)
	svc := auth.NewService(store, store, issuer, []auth.Provider{local.New(store, store)}, auth.WithClosedRegistration())
	login, err := svc.Login(ctx, "friend@example.com", password)
	require.NoError(t, err)
	assert.Equal(t, "created user "+login.UserID+"\n", out.String())

	assert.ErrorIs(t, runUser(ctx, args, strings.NewReader("AnotherPassword123!"), &out), errAccountExisted)
	_, err = svc.Login(ctx, "friend@example.com", password)
	assert.NoError(t, err, "the existing account is unchanged")

	// With a table prefix the account goes to the prefixed tables only.
	for _, table := range []string{"users", "local_credentials"} {
		_, err := db.Pool.Exec(ctx, "CREATE TABLE pfx_"+table+" (LIKE "+table+" INCLUDING ALL)")
		require.NoError(t, err)
	}
	t.Setenv("PSINA_DB_TABLEPREFIX", "pfx_")
	args[len(args)-1] = "prefixed@example.com"
	require.NoError(t, runUser(ctx, args, strings.NewReader(password), &out))
	count := func(table string) (n int) {
		require.NoError(t, db.Pool.QueryRow(ctx, "SELECT count(*) FROM "+table+" WHERE email = 'prefixed@example.com'").Scan(&n))
		return n
	}
	assert.Equal(t, 1, count("pfx_users"))
	assert.Zero(t, count("users"))
}
