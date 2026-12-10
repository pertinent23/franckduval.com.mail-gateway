package backend

// callbackEnvelope defines the exact top-level shape sent to each subscriber.
type callbackEnvelope struct {
	Operation string `json:"operation"`
	Data      any    `json:"data"`
}
