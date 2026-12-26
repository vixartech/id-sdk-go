package id

import (
	"context"
	"encoding/json"
	"fmt"
)

const jsonNull = "null"

// Introspection is the provider's response. The caller must enforce its own
// client, audience and scope policy in addition to checking Active.
type Introspection struct {
	Active    bool     `json:"active"`
	Subject   string   `json:"sub"`
	ClientID  string   `json:"client_id"`
	Audience  Audience `json:"aud"`
	Scope     string   `json:"scope"`
	TokenType string   `json:"token_type"`
	ExpiresAt int64    `json:"exp"`
}

// Audience accepts the string or string-array forms allowed in OAuth responses.
type Audience []string

// UnmarshalJSON decodes a token audience.
func (a *Audience) UnmarshalJSON(data []byte) error {
	if string(data) == jsonNull {
		*a = nil

		return nil
	}

	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = Audience{single}

		return nil
	}

	var multiple []string
	if err := json.Unmarshal(data, &multiple); err != nil {
		return fmt.Errorf("decode audience: %w", err)
	}

	*a = multiple

	return nil
}

// Inspect queries the standard introspection endpoint using confidential client credentials.
func (c *Client) Inspect(ctx context.Context, token string) (Introspection, error) {
	var result Introspection
	if c.config.ClientSecret == "" || token == "" || c.introspectionURL == "" {
		return result, errInvalid
	}

	response, err := c.postToken(ctx, c.introspectionURL, token)
	if err != nil {
		return result, err
	}

	if err := json.Unmarshal(response, &result); err != nil {
		return Introspection{}, ErrUnavailable
	}

	return result, nil
}
