package backend

// deliveryDecision contains the subscriber's SMTP accept/reject response.
type deliveryDecision struct {
	Accepted *bool  `json:"accepted"`
	Message  string `json:"message"`
}
