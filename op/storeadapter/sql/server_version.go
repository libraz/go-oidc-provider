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
// adapter's statements, or whose session would store altered values. It asks
// nothing of the other engines.
func (s *Store) checkServer(ctx context.Context, r runner) error {
	if s.dialect.name != "mysql" {
		return nil
	}
	var version, mode string
	if err := r.QueryRowContext(ctx, "SELECT VERSION(), @@SESSION.sql_mode").Scan(&version, &mode); err != nil {
		return fmt.Errorf("oidcsql: read the server version and sql_mode: %w", err)
	}
	if err := checkMySQLVersion(version); err != nil {
		return err
	}
	return checkMySQLMode(mode)
}

// checkMySQLMode refuses a session without a strict mode. MySQL then cuts an
// over-long value to its column and reports success, so two client IDs or
// subjects could be stored as one.
func checkMySQLMode(mode string) error {
	for name := range strings.SplitSeq(mode, ",") {
		if name == "STRICT_TRANS_TABLES" || name == "STRICT_ALL_TABLES" {
			return nil
		}
	}
	return fmt.Errorf("oidcsql: sql_mode %q is not strict, so MySQL would cut over-long values without an error; "+
		"add STRICT_TRANS_TABLES to the server's sql_mode, or set it on every connection through the DSN (sql_mode=%%27STRICT_TRANS_TABLES%%27 with go-sql-driver/mysql)", mode)
}

// minMySQLVersion is the oldest MySQL that parses the row alias of
// INSERT ... AS new ON DUPLICATE KEY UPDATE.
const minMySQLVersion = "8.0.20"

// plainMySQLVersion matches the version of a MySQL server without another
// vendor's marker; the suffixes are the ones MySQL's own builds add.
var plainMySQLVersion = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)(?:-(?:log|debug|community|commercial|enterprise))*$`)

// checkMySQLVersion refuses what is known not to run: MariaDB and MySQL
// before [minMySQLVersion]. Any other version passes to the schema checks.
func checkMySQLVersion(version string) error {
	if strings.Contains(strings.ToLower(version), "mariadb") {
		return fmt.Errorf("oidcsql: server version %s: MariaDB is not supported, because it does not parse the row alias in the adapter's upserts; use MySQL %s or newer", version, minMySQLVersion)
	}
	number, minimum := mysqlVersionNumber(version), mysqlVersionNumber(minMySQLVersion)
	if number != nil && slices.Compare(number, minimum) < 0 {
		return fmt.Errorf("oidcsql: server version %s: the MySQL dialect needs MySQL %s or newer", version, minMySQLVersion)
	}
	return nil
}

// mysqlVersionNumber returns the three numbers of a [plainMySQLVersion], or
// nil for any other version.
func mysqlVersionNumber(version string) []int {
	parts := plainMySQLVersion.FindStringSubmatch(version)
	if parts == nil {
		return nil
	}
	number := make([]int, 0, 3)
	for _, part := range parts[1:] {
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil
		}
		number = append(number, n)
	}
	return number
}
