package delivery

// ValidationError identifies an invalid outgoing email message or transport configuration.
type ValidationError struct {
	Err error
}

// Error returns the underlying validation failure description.
func (err *ValidationError) Error() string {
	if err == nil || err.Err == nil {
		return "invalid delivery request"
	}
	return err.Err.Error()
}

// Unwrap exposes the underlying error for errors.Is and errors.As checks.
func (err *ValidationError) Unwrap() error {
	if err == nil {
		return nil
	}
	return err.Err
}
