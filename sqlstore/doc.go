// Package sqlstore provides a [session.Store] backed by database/sql.
//
// It supports Generic, MySQL, PostgreSQL, and SQLite dialects.
//
// Example schema:
//
//	CREATE TABLE web_sessions (
//		id TEXT PRIMARY KEY,
//		data BLOB NOT NULL,
//		expires_at TIMESTAMP NOT NULL
//	);
//	CREATE INDEX web_sessions_expires_at_idx ON web_sessions (expires_at);
//
// Usage:
//
//	store, err := sqlstore.New(db, &sqlstore.Opts{
//		Dialect: sqlstore.SQLite,
//	})
//	if err != nil {
//		log.Fatal(err)
//	}
//	if err := store.CreateTable(context.Background()); err != nil {
//		log.Fatal(err)
//	}
//	mgr, err := session.NewManager(store, session.ManagerOptions{})
package sqlstore
