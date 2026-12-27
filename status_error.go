package id

import (
	"fmt"
)

// StatusError reports a provider response without exposing its body or credentials.
type StatusError struct {
	StatusCode int
}

// Error returns the provider's HTTP status.
func (e StatusError) Error() string {
	return fmt.Sprintf("identity provider returned status %d", e.StatusCode)
}
