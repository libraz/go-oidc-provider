package oidcsql

// MinMySQLVersion lets the engine tests run the oldest supported server.
const MinMySQLVersion = minMySQLVersion

// GrantBySubjectClientQuery lets a test explain the lookup with a real server.
func (s *Store) GrantBySubjectClientQuery() string { return s.queries.grantFindBySubjectClient }
