package oidcsql

import "testing"

func TestCheckMySQLVersion(t *testing.T) {
	t.Parallel()
	for version, supported := range map[string]bool{
		"8.0.20":                     true,
		"8.0.36-28":                  true,
		"8.4.6":                      true,
		"9.7.4":                      true,
		"26.10.0":                    true,
		"8.0.mysql_aurora.3.04.0":    true,
		"8.0.11-TiDB-v8.5.0":         true,
		"5.7.25-OtherVendor-v4":      true,
		"unknown":                    true,
		"":                           true,
		"8.0.19":                     false,
		"5.7.44-log":                 false,
		"10.11.6-MariaDB":            false,
		"11.4.5-MariaDB-ubu2404-log": false,
	} {
		if err := checkMySQLVersion(version); (err == nil) != supported {
			t.Errorf("checkMySQLVersion(%q) = %v, want supported = %v", version, err, supported)
		}
	}
}

func TestCheckMySQLMode(t *testing.T) {
	t.Parallel()
	for mode, strict := range map[string]bool{
		"ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE": true,
		"STRICT_ALL_TABLES":                   true,
		"":                                    false,
		"ANSI_QUOTES":                         false,
		"NO_ENGINE_SUBSTITUTION,NO_ZERO_DATE": false,
	} {
		if err := checkMySQLMode(mode); (err == nil) != strict {
			t.Errorf("checkMySQLMode(%q) = %v, want strict = %v", mode, err, strict)
		}
	}
}
