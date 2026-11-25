module lds.li/session/storee2e

go 1.27

require (
	github.com/go-sql-driver/mysql v1.8.0
	github.com/jackc/pgx/v5 v5.7.2
	github.com/mattn/go-sqlite3 v1.14.28
	github.com/valkey-io/valkey-go v1.0.80
	lds.li/session v0.0.0-00010101000000-000000000000
	lds.li/session/valkeystore v0.0.0-00010101000000-000000000000
)

require (
	filippo.io/edwards25519 v1.1.0 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.2 // indirect
	golang.org/x/crypto v0.53.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

replace (
	lds.li/session => ..
	lds.li/session/valkeystore => ../valkeystore
)
