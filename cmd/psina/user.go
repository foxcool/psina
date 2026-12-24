package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/foxcool/psina/auth"
	"github.com/foxcool/psina/entity"
	"github.com/foxcool/psina/provider/local"
	"github.com/foxcool/psina/store"
	"github.com/foxcool/psina/store/postgres"
	"github.com/google/uuid"
	"github.com/spf13/pflag"
)

const userUsage = "usage: psina user create [-c config.yaml] [--password-stdin] <email>"

// maxPasswordInput bounds what --password-stdin reads: above any valid
// password (MaxPasswordLength runes of up to 4 bytes), so a longer input is
// refused as too long, never cut to fit.
const maxPasswordInput = 4*auth.MaxPasswordLength + 64

// errAccountExisted keeps the operator from taking an account somebody else
// registered, with a password of their own, for the one they meant to create.
var errAccountExisted = errors.New("an account with this email already exists and was not changed: check who created it and when, anyone could register the email while registration was open")

// accountStore is what creating an account needs; one backend serves both.
type accountStore interface {
	auth.UserStore
	auth.CredentialStore
}

// runUser handles "psina user create", the operator's way to add a user while
// registration is closed. It writes to the configured database directly, so it
// needs the server's own configuration and no running server.
func runUser(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	f := pflag.NewFlagSet("psina user", pflag.ContinueOnError)
	f.Usage = func() {
		_, _ = fmt.Fprintf(stdout, "%s\n\n%s", userUsage, f.FlagUsages())
	}
	configFile := f.StringP("config", "c", "", "Path to config file (yaml)")
	passwordStdin := f.Bool("password-stdin", false, "Read the password from stdin; without it the user signs in with OAuth")
	if err := f.Parse(args); errors.Is(err, pflag.ErrHelp) {
		return nil
	} else if err != nil {
		// Not err itself: it quotes the argument, which may be a password typed
		// after --password-stdin=.
		return errors.New("invalid flags (--password-stdin takes no value, the password comes from stdin); " + userUsage)
	}
	if f.NArg() != 2 || f.Arg(0) != "create" {
		return errors.New(userUsage)
	}

	var configArgs []string
	if *configFile != "" {
		configArgs = []string{"-c", *configFile}
	}
	config, err := loadConfig(configArgs)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	if config.DB.URL == "" {
		return errors.New("db.url is empty: the in-memory store belongs to the running server")
	}

	var password string
	if *passwordStdin {
		if password, err = readPassword(stdin); err != nil {
			return err
		}
	} else if !canClaimByEmail(config) {
		return errors.New("nobody could sign in to an account without a password: it needs an OAuth provider and oauth.autolinkemail; use --password-stdin")
	}

	db, err := postgres.NewWithDSN(ctx, config.DB.URL, postgres.WithTablePrefix(config.DB.TablePrefix))
	if err != nil {
		return fmt.Errorf("connect to postgres: %w", err)
	}
	defer db.Close()

	id, err := createAccount(ctx, db, f.Arg(1), password)
	if errors.Is(err, store.ErrUserExists) {
		return errAccountExisted
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "created user %s\n", id)
	return err
}

// canClaimByEmail reports whether a first OAuth sign-in reaches an account
// that has only an email.
func canClaimByEmail(c *Config) bool {
	return c.OAuth.AutoLinkEmail && (c.OAuth.Google.ClientID != "" || c.OAuth.GitHub.ClientID != "")
}

// readPassword reads a non-empty password, dropping the line end echo and
// openssl add.
func readPassword(r io.Reader) (string, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxPasswordInput))
	if err != nil {
		return "", fmt.Errorf("read password: %w", err)
	}
	password := strings.TrimRight(string(data), "\r\n")
	// An empty password would mean "no password" to createAccount.
	if err := auth.ValidatePassword(password); err != nil {
		return "", err
	}
	return password, nil
}

// createAccount adds a user under the same rules as Register. An empty
// password creates an account with only an email: the first OAuth sign-in with
// that verified email links to it.
func createAccount(ctx context.Context, accounts accountStore, email, password string) (string, error) {
	email, err := auth.NormalizeEmail(email)
	if err != nil {
		return "", err
	}
	if password != "" {
		identity, err := local.New(accounts, accounts).Register(ctx, &entity.RegisterRequest{Email: email, Password: password})
		if err != nil {
			return "", err
		}
		return identity.UserID, nil
	}

	id, err := uuid.NewV7()
	if err != nil {
		return "", fmt.Errorf("generate user id: %w", err)
	}
	user := &entity.User{ID: id.String(), Email: email}
	if err := accounts.Create(ctx, user); err != nil {
		return "", fmt.Errorf("create user: %w", err)
	}
	return user.ID, nil
}
