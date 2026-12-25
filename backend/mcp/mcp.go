// Package mcp lets AI agents use ProxCenter over the Model Context Protocol, at
// /mcp. See docs/mcp.md.
//
// It has no rights, no rules and no data of its own. Every tool is one route of
// the API, and the server sends the request to it from inside the program with
// the token of the caller. So the scopes, the tenant, the limits and the audit
// row are those of the route. What this package adds is about agents: which
// tools a token has, a switch for changes that a person turns on, a question
// before what is dangerous, and answers that a model can use.
package mcp
