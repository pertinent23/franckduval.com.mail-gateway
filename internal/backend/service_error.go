package backend

import "fmt"

// ServiceError reports a non-success HTTP response from a subscriber service.
type ServiceError struct {
	StatusCode int
	Message    string
}

// Error formats the subscriber response status and a bounded response message.
func (err *ServiceError) Error() string {
	return fmt.Sprintf("subscriber service returned HTTP %d: %s", err.StatusCode, err.Message)
}
