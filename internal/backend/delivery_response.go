package backend

// DeliveryResponse carries the subscriber's accept or reject decision.
type DeliveryResponse struct {
	Accepted bool   `json:"accepted"`
	Message  string `json:"message"`
}
