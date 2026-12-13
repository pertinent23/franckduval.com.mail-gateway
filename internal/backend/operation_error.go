package backend

// OperationError reports an application-level rejection ({"ok": false}) from a subscriber.
type OperationError struct {
	Message string
}

// Error returns the subscriber's application error message.
func (err *OperationError) Error() string {
	return err.Message
}
