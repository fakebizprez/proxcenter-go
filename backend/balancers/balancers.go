// Package balancers puts public addresses in front of the guests of tenants. Behind
// each stand one or two machines of the provider that run HAProxy and keepalived. See
// docs/load-balancers.md.
//
// The idea: a tenant says what it wants in values, and never in text. What the
// machines run is built from these values alone, each time anew, and goes in through
// the guest agent, because ProxCenter has no way into the network of a tenant.
//
//   - listener.go has what a tenant may ask for
//   - words.go has the only way to write a line, and config.go the two files
package balancers

type object = map[string]any
