package main

import (
	"errors"
	"testing"

	"github.com/spf13/cobra"
)

type stepRecorder struct {
	version uint
	steps   int
	err     error
}

func (r *stepRecorder) Version() (uint, bool, error) { return r.version, false, nil }

func (r *stepRecorder) Steps(steps int) error {
	if r.err == nil {
		r.version, r.steps = r.version-1, r.steps+steps
	}
	return r.err
}

func TestRollbackUsesOnlyRequestedSteps(t *testing.T) {
	once := func(op func() error) error { return op() }
	for _, steps := range []int{1, 3} {
		r := &stepRecorder{version: 9}
		if err := rollbackSteps(r, once, steps); err != nil || r.steps != -steps {
			t.Fatalf("rollback %d: invoked %d, error %v", steps, r.steps, err)
		}
	}
	for _, steps := range []int{0, -1} {
		r := &stepRecorder{version: 9}
		if err := rollbackSteps(r, once, steps); err == nil || r.steps != 0 {
			t.Fatalf("invalid step count %d reached database", steps)
		}
	}
	want := errors.New("migration failed")
	if err := rollbackSteps(&stepRecorder{version: 9, err: want}, once, 1); !errors.Is(err, want) {
		t.Fatalf("rollback error lost: %v", err)
	}
}

// A version written without --to would be ignored, and `down` would roll back one migration.
func TestMigrateCommandsTakeNoArguments(t *testing.T) {
	for _, cmd := range []*cobra.Command{migrateUpCmd, migrateDownCmd, migrateFreshCmd} {
		if err := cmd.ValidateArgs([]string{"129"}); err == nil {
			t.Errorf("migrate %s takes an argument and ignores it", cmd.Name())
		}
	}
}
