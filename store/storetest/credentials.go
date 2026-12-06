package storetest

import (
	"context"
	"testing"

	"github.com/foxcool/psina/entity"
	"github.com/foxcool/psina/store"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Credentials checks the CredentialStore round trip: saving again replaces
// the hash (password change), creating a user with its password is all or
// nothing, and a user without one is reported as such.
func Credentials(t *testing.T, newStore NewBackend) {
	ctx := context.Background()

	t.Run("save, get, replace", func(t *testing.T) {
		s := newStore(t)
		userID := createUser(t, s)

		require.NoError(t, s.SavePasswordHash(ctx, userID, "first"))
		got, err := s.GetPasswordHash(ctx, userID)
		require.NoError(t, err)
		assert.Equal(t, "first", got)

		require.NoError(t, s.SavePasswordHash(ctx, userID, "second"))
		got, err = s.GetPasswordHash(ctx, userID)
		require.NoError(t, err)
		assert.Equal(t, "second", got)
	})

	t.Run("create with password stores both", func(t *testing.T) {
		s := newStore(t)
		user := &entity.User{ID: uuid.New().String(), Email: "new@example.com"}
		require.NoError(t, s.CreateUserWithPassword(ctx, user, "hash"))

		got, err := s.GetByEmail(ctx, "new@example.com")
		require.NoError(t, err)
		assert.Equal(t, user.ID, got.ID)
		hash, err := s.GetPasswordHash(ctx, user.ID)
		require.NoError(t, err)
		assert.Equal(t, "hash", hash)
	})

	t.Run("create with duplicate email stores nothing", func(t *testing.T) {
		s := newStore(t)
		existing := &entity.User{ID: uuid.New().String(), Email: "taken@example.com"}
		require.NoError(t, s.Create(ctx, existing))

		user := &entity.User{ID: uuid.New().String(), Email: "taken@example.com"}
		err := s.CreateUserWithPassword(ctx, user, "hash")
		assert.ErrorIs(t, err, store.ErrUserExists)

		_, err = s.GetByID(ctx, user.ID)
		assert.ErrorIs(t, err, store.ErrUserNotFound)
		_, err = s.GetPasswordHash(ctx, user.ID)
		assert.ErrorIs(t, err, store.ErrCredentialNotFound, "no password without its user")
		_, err = s.GetPasswordHash(ctx, existing.ID)
		assert.ErrorIs(t, err, store.ErrCredentialNotFound, "the existing account gets no password")
	})

	t.Run("create with duplicate id stores nothing", func(t *testing.T) {
		s := newStore(t)
		existing := createUser(t, s)

		err := s.CreateUserWithPassword(ctx, &entity.User{ID: existing, Email: "new@example.com"}, "hash")
		assert.ErrorIs(t, err, store.ErrUserExists)

		_, err = s.GetPasswordHash(ctx, existing)
		assert.ErrorIs(t, err, store.ErrCredentialNotFound, "the existing account gets no password")
		_, err = s.GetByEmail(ctx, "new@example.com")
		assert.ErrorIs(t, err, store.ErrUserNotFound)
	})

	t.Run("not found", func(t *testing.T) {
		s := newStore(t)
		_, err := s.GetPasswordHash(ctx, createUser(t, s))
		assert.ErrorIs(t, err, store.ErrCredentialNotFound)
		_, err = s.GetPasswordHash(ctx, uuid.New().String())
		assert.ErrorIs(t, err, store.ErrCredentialNotFound)
	})
}
