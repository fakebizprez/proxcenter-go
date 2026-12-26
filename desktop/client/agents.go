package client

import (
	"context"
	"net/http"
	"net/url"
)

// Agents is what AI agents may do with a token of a program.
type Agents struct {
	Changes bool        `json:"changes"` // they may also change something
	Ask     string      `json:"ask"`     // AskDangerous or AskEvery
	Tools   []AgentTool `json:"tools"`
}

// AgentTool is one thing an agent can do. Those that change something are in the
// list also while no agent may use them.
type AgentTool struct {
	Name    string `json:"name"`
	About   string `json:"about"`
	Changes bool   `json:"changes"`
	Asks    bool   `json:"asks"`
}

// Which changes an agent must confirm.
const (
	AskDangerous = "dangerous"
	AskEvery     = "every"
)

// AgentAddress is what a person enters in an agent.
func (c *Client) AgentAddress() string { return c.Server() + "/mcp" }

func agentsOf(token string) string {
	return "/api/v1/settings/api-tokens/" + url.PathEscape(token) + "/mcp"
}

// Agents reads what agents may do with a token.
func (c *Client) Agents(ctx context.Context, token string) (Agents, error) {
	return read[Agents](ctx, c, agentsOf(token))
}

// SetAgents changes it.
func (c *Client) SetAgents(ctx context.Context, token string, changes bool, ask string) error {
	return c.tell(ctx, http.MethodPut, agentsOf(token), map[string]any{"changes": changes, "ask": ask})
}
