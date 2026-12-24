package main

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/foxcool/psina/auth"
	"github.com/foxcool/psina/provider/local"
	"github.com/foxcool/psina/store"
	"github.com/foxcool/psina/store/memory"
	"github.com/foxcool/psina/token"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadConfig_RegistrationMode(t *testing.T) {
	devEnv(t)

	config, err := loadConfig(nil)
	require.NoError(t, err)
	assert.Equal(t, registrationOpen, config.Registration.Mode, "open by default")

	config, err = loadConfig([]string{"-c", writeConfig(t, "registration:\n  mode: closed\n")})
	require.NoError(t, err)
	assert.Equal(t, registrationClosed, config.Registration.Mode)

	// Naming registration without a usable mode never means open.
	for _, yaml := range []string{
		"registration:\n", "registration: {}\n", "registration:\n  mode:\n", "registration:\n  mode: null\n",
		"registration.mode:\n", "registration:\n  mode: \"\"\n", "registration: closed\n",
		"registration:\n  mod: closed\n", "Registration:\n  Mod: closed\n", "registrationMode: closed\n",
		"registration:\n  mode: closed\n  mod: open\n",
	} {
		_, err = loadConfig([]string{"-c", writeConfig(t, yaml)})
		assert.ErrorContains(t, err, "registration.mode", "yaml %q", yaml)
	}
	for _, name := range []string{"PSINA_REGISTRATIONMODE", "PSINA_REGISTRATION_MOD", "PSINA_REGISTRATION"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "closed")
			_, err := loadConfig(nil)
			assert.ErrorContains(t, err, "registration.mode")
		})
	}

	// A value that is not a mode never falls back to open.
	for _, mode := range []string{"", "close", "false"} {
		t.Setenv("PSINA_REGISTRATION_MODE", mode)
		_, err = loadConfig(nil)
		assert.ErrorContains(t, err, "registration.mode", "mode %q", mode)
	}
	t.Setenv("PSINA_REGISTRATION_MODE", "closed")
	config, err = loadConfig(nil)
	require.NoError(t, err)
	assert.Equal(t, registrationClosed, config.Registration.Mode)
}

func TestCreateAccount(t *testing.T) {
	const password = "SecurePassword123!"
	ctx := context.Background()
	memStore := memory.New()

	id, err := createAccount(ctx, memStore, " Friend@Example.com ", password)
	require.NoError(t, err)
	issuer, err := token.New()
	require.NoError(t, err)
	svc := auth.NewService(memStore, memStore, issuer, []auth.Provider{local.New(memStore, memStore)}, auth.WithClosedRegistration())
	login, err := svc.Login(ctx, "friend@example.com", password)
	require.NoError(t, err)
	assert.Equal(t, id, login.UserID)

	id, err = createAccount(ctx, memStore, "oauth@example.com", "")
	require.NoError(t, err)
	user, err := memStore.GetByEmail(ctx, "oauth@example.com")
	require.NoError(t, err)
	assert.Equal(t, id, user.ID)
	_, err = memStore.GetPasswordHash(ctx, id)
	assert.ErrorIs(t, err, store.ErrCredentialNotFound)

	for _, pw := range []string{"", password} {
		_, err = createAccount(ctx, memStore, "friend@example.com", pw)
		assert.ErrorIs(t, err, store.ErrUserExists)
		_, err = createAccount(ctx, memStore, "not-an-email", pw)
		assert.ErrorIs(t, err, auth.ErrInvalidEmail)
	}
}

func TestReadPassword(t *testing.T) {
	got, err := readPassword(strings.NewReader("with spaces \n"))
	require.NoError(t, err)
	assert.Equal(t, "with spaces ", got)

	_, err = readPassword(strings.NewReader("\n"))
	assert.ErrorIs(t, err, auth.ErrPasswordTooShort, "an empty stdin is not a passwordless account")
	_, err = readPassword(strings.NewReader(strings.Repeat("я", 10_000)))
	assert.ErrorIs(t, err, auth.ErrPasswordTooLong)
}

// A password typed as the flag's value must not reach a terminal or a log.
func TestRunUser_FlagErrorHidesValue(t *testing.T) {
	const secret = "hunter2-hunter2"
	for _, arg := range []string{"--password-stdin=" + secret, "--password=" + secret, "-p" + secret} {
		var out strings.Builder
		err := runUser(context.Background(), []string{"create", arg, "a@example.com"}, strings.NewReader(""), &out)
		require.ErrorContains(t, err, "usage", arg)
		assert.NotContains(t, err.Error()+out.String(), secret, arg)
	}
}

// Everything refused before the database is reached.
func TestRunUser_Refusals(t *testing.T) {
	devEnv(t)
	const url = "postgres://db.invalid/psina"
	tests := []struct {
		name    string
		args    []string
		env     map[string]string
		wantErr string
	}{
		{"no command", nil, nil, "usage"},
		{"unknown command", []string{"crate", "a@example.com"}, nil, "usage"},
		{"no email", []string{"create"}, nil, "usage"},
		{"in-memory store", []string{"create", "a@example.com"}, nil, "db.url"},
		{"no password and no oauth", []string{"create", "a@example.com"}, map[string]string{"PSINA_DB_URL": url}, "--password-stdin"},
		{"no password and linking off", []string{"create", "a@example.com"}, map[string]string{
			"PSINA_DB_URL": url, "PSINA_OAUTH_AUTOLINKEMAIL": "false", "PSINA_OAUTH_GOOGLE_CLIENTID": "id",
			"PSINA_OAUTH_GOOGLE_CLIENTSECRET": "secret", "PSINA_OAUTH_GOOGLE_REDIRECTURIS": "https://a.example/cb",
		}, "--password-stdin"},
		{"empty password", []string{"create", "--password-stdin", "a@example.com"}, map[string]string{"PSINA_DB_URL": url}, "password must be"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			assert.ErrorContains(t, runUser(context.Background(), tt.args, strings.NewReader(""), io.Discard), tt.wantErr)
		})
	}
}
