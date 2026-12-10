package imapserver

// binarySectionSizePayload selects a MIME part whose decoded size is requested.
type binarySectionSizePayload struct {
	Part []int `json:"part,omitempty"`
}
