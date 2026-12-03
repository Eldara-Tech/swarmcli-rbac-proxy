// SPDX-License-Identifier: AGPL-3.0-only
// Copyright © 2026 Eldara Tech

package store

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// pgSchemaDDLHashes records the DDL each schema version is built by. A database
// at pgSchemaVersion is opened without running any DDL, so a DDL change under an
// unchanged version would never reach a database that is already there.
var pgSchemaDDLHashes = map[int]string{
	1: "35d345a5ad5c6cd144022305ebce65b1ec584f743404352d16128269db5da5c6",
}

func TestPgSchemaVersionTracksDDL(t *testing.T) {
	sum := sha256.Sum256([]byte(strings.Join(pgSchemaDDL, "\n;\n")))
	got := hex.EncodeToString(sum[:])
	if want, ok := pgSchemaDDLHashes[pgSchemaVersion]; !ok || got != want {
		t.Fatalf("pgSchemaDDL (sha256 %s) is not the DDL recorded for pgSchemaVersion %d: "+
			"after changing the DDL, bump pgSchemaVersion and record this hash under it", got, pgSchemaVersion)
	}
}
