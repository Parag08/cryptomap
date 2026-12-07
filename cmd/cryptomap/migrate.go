package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/Parag08/cryptomap/internal/config"
	"github.com/Parag08/cryptomap/internal/store/postgres"
)

func newMigrateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "migrate",
		Short: "Apply, roll back or list database migrations",
		Long:  "Database migrations are embedded in the binary. Needs CRYPTOMAP_DATABASE_URL.",
		// Without these, cobra prints help and exits 0 for a mistyped subcommand.
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}

	// with loads the database config and opens a migrator for one command.
	with := func(run func(cmd *cobra.Command, m *postgres.Migrator, db config.Database) error) func(*cobra.Command, []string) error {
		return func(cmd *cobra.Command, _ []string) error {
			src, err := config.FromOS()
			if err != nil {
				return err
			}
			var db config.Database
			if err := config.Load(src, &db); err != nil {
				return err
			}
			m, err := postgres.NewMigrator(db.URL.Reveal())
			if err != nil {
				return err
			}
			defer func() { _ = m.Close() }()
			return run(cmd, m, db)
		}
	}

	cmd.AddCommand(
		&cobra.Command{
			Use:   "up",
			Short: "Apply all pending migrations and create the organization if there is none",
			Args:  cobra.NoArgs,
			RunE: with(func(cmd *cobra.Command, m *postgres.Migrator, db config.Database) error {
				ctx, out := cmd.Context(), cmd.OutOrStdout()
				n, err := m.Up(ctx)
				if err != nil {
					return err
				}
				_, _ = fmt.Fprintf(out, "applied %d migration(s)\n", n)

				pool, err := postgres.Open(ctx, db.URL.Reveal())
				if err != nil {
					return err
				}
				defer pool.Close()
				org, created, err := postgres.EnsureDefaultOrg(ctx, pool, db.OrgName)
				if err != nil {
					return err
				}
				if created {
					_, _ = fmt.Fprintf(out, "created organization %q\n", org.Name)
				}
				return nil
			}),
		},
		&cobra.Command{
			Use:   "down",
			Short: "Roll back the most recent migration",
			Args:  cobra.NoArgs,
			RunE: with(func(cmd *cobra.Command, m *postgres.Migrator, _ config.Database) error {
				ok, err := m.Down(cmd.Context())
				if err != nil {
					return err
				}
				msg := "rolled back 1 migration"
				if !ok {
					msg = "nothing to roll back"
				}
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), msg)
				return nil
			}),
		},
		&cobra.Command{
			Use:   "status",
			Short: "List migrations and whether each is applied",
			Args:  cobra.NoArgs,
			RunE: with(func(cmd *cobra.Command, m *postgres.Migrator, _ config.Database) error {
				sts, err := m.Status(cmd.Context())
				if err != nil {
					return err
				}
				for _, s := range sts {
					state := "pending"
					if s.Applied {
						state = "applied"
					}
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%-8s %s\n", state, s.Name)
				}
				return nil
			}),
		},
	)
	return cmd
}
