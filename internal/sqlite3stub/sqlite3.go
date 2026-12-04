// Package sqlite3stub mirrors the two mattn/go-sqlite3 symbols used by tests,
// letting the service test package compile on hosts without cgo. NEVER imported
// by production code; CI overrides via the real driver.
package sqlite3stub

// Error mirrors sqlite3.Error for tests.
type Error struct{ Code, ExtendedCode int }

// Error implements the error interface.
func (e Error) Error() string { return "stub sqlite error" }

// ErrConstraintUnique mirrors sqlite3.ErrConstraintUnique (extended code).
const ErrConstraintUnique = 2067
