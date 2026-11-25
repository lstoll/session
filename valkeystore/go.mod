module lds.li/session/valkeystore

go 1.27

require (
	github.com/valkey-io/valkey-go v1.0.80
	lds.li/session v0.0.0-00010101000000-000000000000
)

require golang.org/x/sys v0.50.0 // indirect

replace lds.li/session => ..
