// Package jobs runs background work on the Postgres-backed job queue
// (riverqueue/river): scans of a source, and the retention pass.
//
// River owns its tables (river_job and friends, created by migration 00003)
// and its SQL; they hold job arguments only, which are IDs. Everything a job
// reads or writes about a customer goes through the stores.
package jobs
