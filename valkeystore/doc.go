// Package valkeystore provides a [session.Store] backed by Valkey (or Redis)
// using github.com/valkey-io/valkey-go.
//
// It works with standalone, Sentinel, and Cluster deployments without Lua
// scripts. Session keys share a "s:{<id hash>}:" hash tag so multi-key Get
// and Delete stay within one Cluster slot.
//
// Important: configure Valkey/Redis with "maxmemory-policy noeviction" when
// using DBSC so device-binding records cannot be evicted before their
// expiresAt.
package valkeystore
