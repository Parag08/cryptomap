package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/Parag08/cryptomap/internal/auth"
	"github.com/Parag08/cryptomap/internal/config"
	"github.com/Parag08/cryptomap/internal/service"
	"github.com/Parag08/cryptomap/internal/store/postgres"
)

// hashParams converts the configured argon2id costs to the types the hash
// function takes, refusing values that do not fit them.
func hashParams(a config.Auth) (auth.Params, error) {
	if a.Argon2MemoryKiB > math.MaxUint32 || a.Argon2Time > math.MaxUint32 {
		return auth.Params{}, errors.New("CRYPTOMAP_ARGON2_MEMORY_KIB and CRYPTOMAP_ARGON2_TIME must fit in 32 bits")
	}
	if a.Argon2Threads > math.MaxUint8 {
		return auth.Params{}, fmt.Errorf("CRYPTOMAP_ARGON2_THREADS must be at most %d", math.MaxUint8)
	}
	return auth.Params{
		MemoryKiB: uint32(a.Argon2MemoryKiB), //nolint:gosec // range checked above; config enforces the minimum
		Time:      uint32(a.Argon2Time),      //nolint:gosec // as above
		Threads:   uint8(a.Argon2Threads),    //nolint:gosec // as above
	}, nil
}

// readPassword reads a password from a terminal prompt (typed twice, not
// echoed) or, when stdin is not a terminal, from the first line of stdin.
// There is no flag for it on purpose: flags end up in shell history and in
// the process list.
func readPassword(cmd *cobra.Command) (string, error) {
	in := cmd.InOrStdin()
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) { //nolint:gosec // a file descriptor fits in int
		prompt := func(label string) (string, error) {
			_, _ = fmt.Fprint(cmd.ErrOrStderr(), label)
			b, err := term.ReadPassword(int(f.Fd())) //nolint:gosec // as above
			_, _ = fmt.Fprintln(cmd.ErrOrStderr())
			if err != nil {
				return "", fmt.Errorf("read password: %w", err)
			}
			return string(b), nil
		}
		first, err := prompt("Password: ")
		if err != nil {
			return "", err
		}
		second, err := prompt("Repeat password: ")
		if err != nil {
			return "", err
		}
		if first != second {
			return "", errors.New("the two passwords do not match")
		}
		return first, nil
	}
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read password from stdin: %w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func newAdminCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "admin",
		Short: "Create users and reset passwords",
		Long: "User administration. Needs CRYPTOMAP_DATABASE_URL. The password is read from a prompt, " +
			"or from stdin when stdin is not a terminal; it is never taken from a flag.",
		// Without these, cobra prints help and exits 0 for a mistyped subcommand.
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}

	// with loads the config, connects and builds the auth service for one command.
	with := func(run func(cmd *cobra.Command, svc *service.Auth, password string) error) func(*cobra.Command, []string) error {
		return func(cmd *cobra.Command, _ []string) error {
			src, err := config.FromOS()
			if err != nil {
				return err
			}
			var (
				db config.Database
				ac config.Auth
			)
			if err := config.Load(src, &db, &ac); err != nil {
				return err
			}
			params, err := hashParams(ac)
			if err != nil {
				return err
			}
			password, err := readPassword(cmd)
			if err != nil {
				return err
			}
			pool, err := postgres.Open(cmd.Context(), db.URL.Reveal())
			if err != nil {
				return err
			}
			defer pool.Close()
			svc := service.NewAuth(postgres.NewAuthStore(pool), slog.New(slog.DiscardHandler),
				service.AuthConfig{PasswordMinLength: ac.PasswordMinLength, Hash: params, MaxConcurrentHashes: ac.MaxConcurrentHashes}, time.Now)
			return run(cmd, svc, password)
		}
	}

	var email, role string
	create := &cobra.Command{
		Use:   "create-user --email you@example.com [--role admin|member]",
		Short: "Create a user in the organization",
		Args:  cobra.NoArgs,
		RunE: with(func(cmd *cobra.Command, svc *service.Auth, password string) error {
			u, err := svc.CreateUser(cmd.Context(), email, password, role)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "created %s %s\n", u.Role, u.Email)
			return nil
		}),
	}
	create.Flags().StringVar(&email, "email", "", "email address the user signs in with")
	create.Flags().StringVar(&role, "role", auth.RoleAdmin, "admin or member")
	_ = create.MarkFlagRequired("email")

	reset := &cobra.Command{
		Use:   "reset-password --email you@example.com",
		Short: "Set a new password and sign the user out everywhere",
		Args:  cobra.NoArgs,
		RunE: with(func(cmd *cobra.Command, svc *service.Auth, password string) error {
			if err := svc.ResetPassword(cmd.Context(), email, password); err != nil {
				return err
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "password updated; existing sessions were signed out")
			return nil
		}),
	}
	reset.Flags().StringVar(&email, "email", "", "email address of the user")
	_ = reset.MarkFlagRequired("email")

	cmd.AddCommand(create, reset)
	return cmd
}
