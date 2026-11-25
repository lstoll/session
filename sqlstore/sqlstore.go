package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"lds.li/session"
)

var tableNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

const (
	// DefaultTableName is the default session table name.
	DefaultTableName = "web_sessions"

	// sqliteTimeFormat is fixed-width UTC ISO8601 so lexicographical comparison
	// matches chronological order and uses the expires_at index.
	sqliteTimeFormat = "2006-01-02T15:04:05.000000000Z"
)

// Dialect identifies a supported SQL dialect.
type Dialect int

const (
	// Generic uses broadly supported SQL syntax.
	Generic Dialect = iota
	// MySQL selects MySQL syntax. Connections should enable
	// clientFoundRows=true so Replace and Touch report matched rows accurately.
	MySQL
	// PostgreSQL selects PostgreSQL syntax.
	PostgreSQL
	// SQLite selects SQLite syntax.
	SQLite
)

// Store is a [session.Store] backed by database/sql.
type Store struct {
	db *sql.DB

	dialect   Dialect
	tableName string
	now       func() time.Time

	addQuery          string
	mysqlPruneQuery   string
	mysqlInsertIgnore string
	replaceQuery      string
	touchQuery        string
	gcQuery           string
}

var _ session.Store = (*Store)(nil)

// Opts configures a [Store].
type Opts struct {
	// TableName defaults to DefaultTableName.
	TableName string
	// Dialect defaults to Generic.
	Dialect Dialect
	// Now returns the current time. Defaults to time.Now.
	Now func() time.Time
}

// New creates a SQL-backed [session.Store]. It does not create or alter
// database schema. Call CreateTable or manage the schema separately.
func New(db *sql.DB, opts *Opts) (*Store, error) {
	if db == nil {
		return nil, errors.New("database is required")
	}
	tableName := DefaultTableName
	dialect := Generic
	now := time.Now

	if opts != nil {
		if opts.TableName != "" {
			tableName = opts.TableName
		}
		dialect = opts.Dialect
		if opts.Now != nil {
			now = opts.Now
		}
	}
	if !tableNamePattern.MatchString(tableName) {
		return nil, fmt.Errorf("invalid table name %q", tableName)
	}

	kv := &Store{
		db:        db,
		dialect:   dialect,
		tableName: tableName,
		now:       now,
	}
	kv.setupQueries()
	return kv, nil
}

func (k *Store) setupQueries() {
	t := k.tableName
	k.replaceQuery = k.formatQuery(fmt.Sprintf(
		`UPDATE %s SET data = ?, expires_at = ? WHERE id = ? AND expires_at > ?`, t))
	k.touchQuery = k.formatQuery(fmt.Sprintf(
		`UPDATE %s SET expires_at = ? WHERE id = ? AND expires_at > ?`, t))
	k.gcQuery = k.formatQuery(fmt.Sprintf(
		`DELETE FROM %s WHERE expires_at <= ?`, t))

	if k.dialect == MySQL {
		k.mysqlPruneQuery = fmt.Sprintf(`DELETE FROM %s WHERE id = ? AND expires_at <= ?`, t)
		k.mysqlInsertIgnore = fmt.Sprintf(`INSERT IGNORE INTO %s (id, data, expires_at) VALUES (?, ?, ?)`, t)
	} else {
		k.addQuery = k.formatQuery(fmt.Sprintf(
			`INSERT INTO %s (id, data, expires_at) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET data = excluded.data, expires_at = excluded.expires_at WHERE %s.expires_at <= ?`,
			t, t))
	}
}

func (k *Store) formatQuery(q string) string {
	if k.dialect != PostgreSQL {
		return q
	}
	var b strings.Builder
	b.Grow(len(q) + 8)
	n := 1
	for i := range len(q) {
		if q[i] == '?' {
			fmt.Fprintf(&b, "$%d", n)
			n++
		} else {
			b.WriteByte(q[i])
		}
	}
	return b.String()
}

func (k *Store) timeParam(t time.Time) any {
	u := t.UTC()
	if k.dialect == SQLite {
		return u.Format(sqliteTimeFormat)
	}
	return u
}

func (k *Store) parseTime(raw any) (time.Time, error) {
	switch v := raw.(type) {
	case time.Time:
		return v.UTC(), nil
	case string:
		return parseTimeString(v)
	case []byte:
		return parseTimeString(string(v))
	default:
		return time.Time{}, fmt.Errorf("unexpected expires_at type %T", raw)
	}
}

func parseTimeString(s string) (time.Time, error) {
	for _, layout := range []string{sqliteTimeFormat, time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("parsing expires_at %q", s)
}

// Get returns one [session.Item] per key in the same order.
func (k *Store) Get(ctx context.Context, keys ...string) ([]session.Item, error) {
	if len(keys) == 0 {
		return nil, nil
	}

	placeholders := strings.Repeat("?,", len(keys))
	placeholders = placeholders[:len(placeholders)-1]
	query := k.formatQuery(fmt.Sprintf(
		`SELECT id, data, expires_at FROM %s WHERE id IN (%s) AND expires_at > ?`,
		k.tableName, placeholders))

	args := make([]any, 0, len(keys)+1)
	for _, key := range keys {
		args = append(args, key)
	}
	args = append(args, k.timeParam(k.now()))

	rows, err := k.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("getting keys: %w", err)
	}
	defer func() { _ = rows.Close() }()

	found := make(map[string]session.Item, len(keys))
	for rows.Next() {
		var (
			id     string
			data   []byte
			rawExp any
		)
		if err := rows.Scan(&id, &data, &rawExp); err != nil {
			return nil, fmt.Errorf("scanning row: %w", err)
		}
		exp, err := k.parseTime(rawExp)
		if err != nil {
			return nil, err
		}
		cp := make([]byte, len(data))
		copy(cp, data)
		found[id] = session.Item{
			Value:     cp,
			ExpiresAt: exp,
			Found:     true,
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterating rows: %w", err)
	}

	items := make([]session.Item, len(keys))
	for i, key := range keys {
		if it, ok := found[key]; ok {
			cp := make([]byte, len(it.Value))
			copy(cp, it.Value)
			it.Value = cp
			items[i] = it
		}
	}
	return items, nil
}

// Add inserts value only when key has no unexpired record.
func (k *Store) Add(ctx context.Context, key string, expiresAt time.Time, value []byte) (bool, error) {
	now := k.timeParam(k.now())
	exp := k.timeParam(expiresAt)

	if k.dialect == MySQL {
		if _, err := k.db.ExecContext(ctx, k.mysqlPruneQuery, key, now); err != nil {
			return false, fmt.Errorf("pruning expired %s: %w", key, err)
		}
		res, err := k.db.ExecContext(ctx, k.mysqlInsertIgnore, key, value, exp)
		if err != nil {
			return false, fmt.Errorf("adding %s: %w", key, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return false, fmt.Errorf("rows affected adding %s: %w", key, err)
		}
		return n > 0, nil
	}

	res, err := k.db.ExecContext(ctx, k.addQuery, key, value, exp, now)
	if err != nil {
		return false, fmt.Errorf("adding %s: %w", key, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("rows affected adding %s: %w", key, err)
	}
	return n > 0, nil
}

// Replace updates value and expiresAt only when key has an unexpired record.
func (k *Store) Replace(ctx context.Context, key string, expiresAt time.Time, value []byte) (bool, error) {
	res, err := k.db.ExecContext(ctx, k.replaceQuery, value, k.timeParam(expiresAt), key, k.timeParam(k.now()))
	if err != nil {
		return false, fmt.Errorf("replacing %s: %w", key, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("rows affected replacing %s: %w", key, err)
	}
	return n > 0, nil
}

// Touch updates expiresAt without modifying value, only when key has an
// unexpired record.
func (k *Store) Touch(ctx context.Context, key string, expiresAt time.Time) (bool, error) {
	res, err := k.db.ExecContext(ctx, k.touchQuery, k.timeParam(expiresAt), key, k.timeParam(k.now()))
	if err != nil {
		return false, fmt.Errorf("touching %s: %w", key, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("rows affected touching %s: %w", key, err)
	}
	return n > 0, nil
}

// Delete removes unexpired records for keys and returns how many were deleted.
func (k *Store) Delete(ctx context.Context, keys ...string) (int, error) {
	if len(keys) == 0 {
		return 0, nil
	}

	placeholders := strings.Repeat("?,", len(keys))
	placeholders = placeholders[:len(placeholders)-1]
	query := k.formatQuery(fmt.Sprintf(
		`DELETE FROM %s WHERE id IN (%s) AND expires_at > ?`,
		k.tableName, placeholders))

	args := make([]any, 0, len(keys)+1)
	for _, key := range keys {
		args = append(args, key)
	}
	args = append(args, k.timeParam(k.now()))

	res, err := k.db.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, fmt.Errorf("deleting keys: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("rows affected deleting keys: %w", err)
	}
	return int(n), nil
}

// GC removes expired records and returns how many rows were deleted.
func (k *Store) GC(ctx context.Context) (deleted int, _ error) {
	result, err := k.db.ExecContext(ctx, k.gcQuery, k.timeParam(k.now()))
	if err != nil {
		return 0, fmt.Errorf("gc: %w", err)
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("getting affected rows count: %w", err)
	}
	return int(rowsAffected), nil
}

// RunGC removes expired values at each interval until ctx is canceled.
func (k *Store) RunGC(ctx context.Context, interval time.Duration, logger *slog.Logger) {
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				if logger != nil {
					logger.InfoContext(ctx, "Garbage collection stopped", "reason", ctx.Err())
				}
				return
			case <-ticker.C:
				deleted, err := k.GC(ctx)
				if err != nil {
					if logger != nil {
						logger.ErrorContext(ctx, "Garbage collection failed", "error", err)
					}
				} else if logger != nil {
					logger.InfoContext(ctx, "Garbage collection successful", "deleted_rows", deleted)
				}
			}
		}
	}()
}

// CreateTable creates the session table and expiration index if absent. It does
// not modify an existing schema.
func (k *Store) CreateTable(ctx context.Context) error {
	var (
		query      string
		indexQuery string
	)

	switch k.dialect {
	case MySQL:
		query = fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			id VARCHAR(255) PRIMARY KEY,
			data BLOB NOT NULL,
			expires_at TIMESTAMP NOT NULL,
			INDEX (expires_at)
		)`, k.tableName)
	case PostgreSQL:
		query = fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			id TEXT PRIMARY KEY,
			data BYTEA NOT NULL,
			expires_at TIMESTAMPTZ NOT NULL
		)`, k.tableName)
		indexQuery = fmt.Sprintf(`CREATE INDEX IF NOT EXISTS %s_expires_at_idx ON %s (expires_at)`,
			k.tableName, k.tableName)
	case SQLite:
		query = fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			id TEXT PRIMARY KEY,
			data BLOB NOT NULL,
			expires_at TEXT NOT NULL
		)`, k.tableName)
		indexQuery = fmt.Sprintf(`CREATE INDEX IF NOT EXISTS %s_expires_at_idx ON %s (expires_at)`,
			k.tableName, k.tableName)
	default:
		query = fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			id TEXT PRIMARY KEY,
			data BLOB NOT NULL,
			expires_at TIMESTAMP NOT NULL
		)`, k.tableName)
		indexQuery = fmt.Sprintf(`CREATE INDEX IF NOT EXISTS %s_expires_at_idx ON %s (expires_at)`,
			k.tableName, k.tableName)
	}

	if _, err := k.db.ExecContext(ctx, query); err != nil {
		return fmt.Errorf("creating table: %w", err)
	}
	if indexQuery != "" {
		if _, err := k.db.ExecContext(ctx, indexQuery); err != nil {
			return fmt.Errorf("creating index: %w", err)
		}
	}
	return nil
}
