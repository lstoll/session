package sqlstore

import (
	"database/sql"
	"strings"
	"testing"
)

func TestNewRejectsInvalidTableName(t *testing.T) {
	for _, name := range []string{"sessions; DROP TABLE users", "schema.sessions", "quoted-name", "1sessions"} {
		if _, err := New(&sql.DB{}, &Opts{TableName: name}); err == nil {
			t.Fatalf("New accepted invalid table name %q", name)
		}
	}
}

func TestNewRejectsNilDatabase(t *testing.T) {
	if _, err := New(nil, nil); err == nil {
		t.Fatal("New accepted nil database")
	}
}

func TestDialectQueryFormatting(t *testing.T) {
	pg, err := New(&sql.DB{}, &Opts{Dialect: PostgreSQL, TableName: "sessions"})
	if err != nil {
		t.Fatalf("New PostgreSQL: %v", err)
	}
	if strings.Contains(pg.addQuery, "?") || !strings.Contains(pg.addQuery, "$4") {
		t.Fatalf("unexpected PostgreSQL addQuery: %s", pg.addQuery)
	}
	if strings.Contains(pg.replaceQuery, "?") || !strings.Contains(pg.replaceQuery, "$4") {
		t.Fatalf("unexpected PostgreSQL replaceQuery: %s", pg.replaceQuery)
	}
	if strings.Contains(pg.touchQuery, "?") || !strings.Contains(pg.touchQuery, "$3") {
		t.Fatalf("unexpected PostgreSQL touchQuery: %s", pg.touchQuery)
	}

	my, err := New(&sql.DB{}, &Opts{Dialect: MySQL, TableName: "sessions"})
	if err != nil {
		t.Fatalf("New MySQL: %v", err)
	}
	if my.mysqlPruneQuery == "" || my.mysqlInsertIgnore == "" {
		t.Fatal("expected MySQL prune and insert-ignore queries")
	}
}
