package oidcsql_test

import "time"

// hungAfter ends a wait that only a hang can make long. It says nothing about
// speed: under the race detector on two busy CPUs an ordinary step takes seconds.
const hungAfter = time.Minute
