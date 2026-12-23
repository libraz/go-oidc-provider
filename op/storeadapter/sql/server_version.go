package oidcsql

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// checkServer refuses a MySQL-protocol server that cannot run the
// adapter's statements. It asks nothing of the other engines.
func (s *Store) checkServer(ctx context.Context, r runner) error {
	if s.dialect.name != "mysql" {
		return nil
	}
	var version string
	if err := r.QueryRowContext(ctx, "SELECT VERSION()").Scan(&version); err != nil {
		return fmt.Errorf("oidcsql: read the server version: %w", err)
	}
	return checkMySQLVersion(version)
}

// plainMySQLVersion matches the version of a MySQL server without another
// vendor's marker; the suffixes are the ones MySQL's own builds add.
var plainMySQLVersion = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)(?:-(?:log|debug|community|commercial|enterprise))*$`)

// checkMySQLVersion refuses what is known not to run: MariaDB and MySQL
// before 8.0.20, whose parsers lack the row alias of INSERT ... AS new ON
// DUPLICATE KEY UPDATE. Any other version passes to the schema checks.
func checkMySQLVersion(version string) error {
	if strings.Contains(strings.ToLower(version), "mariadb") {
		return fmt.Errorf("oidcsql: server version %s: MariaDB is not supported, because it does not parse the row alias in the adapter's upserts; use MySQL 8.0.20 or newer", version)
	}
	parts := plainMySQLVersion.FindStringSubmatch(version)
	if parts == nil {
		return nil
	}
	var number [3]int
	for i := range number {
		n, err := strconv.Atoi(parts[i+1])
		if err != nil {
			return nil //nolint:nilerr // a number out of range is a version this check does not know.
		}
		number[i] = n
	}
	if slices.Compare(number[:], []int{8, 0, 20}) < 0 {
		return fmt.Errorf("oidcsql: server version %s: the MySQL dialect needs MySQL 8.0.20 or newer", version)
	}
	return nil
}
