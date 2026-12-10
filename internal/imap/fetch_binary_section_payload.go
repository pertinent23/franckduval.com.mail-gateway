package imapserver

// fetchBinarySectionPayload describes a binary part and optional range for FETCH.
type fetchBinarySectionPayload struct {
	Part    []int           `json:"part,omitempty"`
	Partial *partialPayload `json:"partial,omitempty"`
	Peek    bool            `json:"peek"`
}
