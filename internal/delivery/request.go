package delivery

// Request combines the selected transport configuration and one outgoing message.
type Request struct {
	Method string  `json:"method"`
	Config Config  `json:"config"`
	Data   Message `json:"data"`
}
