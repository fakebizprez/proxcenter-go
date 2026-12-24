package client

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// Program is an account for a program, which signs in with tokens only.
type Program struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	About  string `json:"description"`
	Tenant string `json:"tenantName"`
	On     bool   `json:"enabled"`
	Roles  []struct {
		Name string `json:"roleName"`
	} `json:"roles"`
	Tokens int        `json:"tokenCount"`
	Last   *time.Time `json:"lastUsedAt"`
}

const programPath = "/api/v1/service-accounts"

func programURL(id string) string { return programPath + "/" + url.PathEscape(id) }

// Programs lists the accounts for programs.
func (c *Client) Programs(ctx context.Context) ([]Program, error) {
	return read[[]Program](ctx, c, programPath)
}

// AddProgram makes an account without roles.
func (c *Client) AddProgram(ctx context.Context, name, about string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, programPath, map[string]string{"name": name, "description": about})
	return err
}

// EnableProgram makes the tokens of an account work, or not.
func (c *Client) EnableProgram(ctx context.Context, id string, on bool) error {
	_, err := Send[struct{}](ctx, c, http.MethodPatch, programURL(id), map[string]bool{"enabled": on})
	return err
}

// DeleteProgram deletes an account with its tokens.
func (c *Client) DeleteProgram(ctx context.Context, id string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, programURL(id), nil)
	return err
}

// Token lets a program in. The token itself is shown once, when it is made.
type Token struct {
	ID      string     `json:"id"`
	Name    string     `json:"name"`
	Prefix  string     `json:"tokenPrefix"`
	Scopes  []string   `json:"scopes"`
	Expires *time.Time `json:"expiresAt"`
	Last    *time.Time `json:"lastUsedAt"`
}

// Tokens lists the tokens of an account.
func (c *Client) Tokens(ctx context.Context, program string) ([]Token, error) {
	return read[[]Token](ctx, c, programURL(program)+"/tokens")
}

// Scopes lists what a token of an account can be allowed: what both the account
// and the caller may do.
func (c *Client) Scopes(ctx context.Context, program string) ([]string, error) {
	a, err := read[struct {
		All []string `json:"grantable"`
	}](ctx, c, "/api/v1/settings/api-tokens/grantable-scopes?serviceAccountId="+url.QueryEscape(program))
	return a.All, err
}

type issued struct {
	Secret string `json:"secret"`
}

// AddToken makes a token and returns it. 0 days means that it never ends.
func (c *Client) AddToken(ctx context.Context, program, name string, scopes []string, days int) (string, error) {
	body := map[string]any{"name": name, "scopes": scopes}
	if days > 0 {
		body["expiresInDays"] = days
	}
	a, err := Send[data[issued]](ctx, c, http.MethodPost, programURL(program)+"/tokens", body)
	return a.Data.Secret, err
}

// RotateToken replaces a token. The old one stops working at once.
func (c *Client) RotateToken(ctx context.Context, program, id string) (string, error) {
	a, err := Send[data[issued]](ctx, c, http.MethodPost, programURL(program)+"/tokens/"+url.PathEscape(id)+"/rotate", nil)
	return a.Data.Secret, err
}

// DeleteToken deletes a token.
func (c *Client) DeleteToken(ctx context.Context, program, id string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, programURL(program)+"/tokens/"+url.PathEscape(id), nil)
	return err
}
