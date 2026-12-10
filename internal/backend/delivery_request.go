package backend

// DeliveryRequest is the SMTP transaction data sent to a subscriber.
type DeliveryRequest struct {
	Protocol  string `json:"protocol"`
	MessageID string `json:"message_id"`
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	Raw       []byte `json:"raw_message"`
}
