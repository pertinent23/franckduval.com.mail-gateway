package imapserver

import "github.com/emersion/go-imap/v2"

// partialPayload identifies a byte range requested from an IMAP section.
type partialPayload struct {
	Offset int64 `json:"offset"`
	Size   int64 `json:"size"`
}

// marshalPartial converts an optional IMAP section range to the backend model.
func marshalPartial(partial *imap.SectionPartial) *partialPayload {
	if partial == nil {
		return nil
	}
	return &partialPayload{Offset: partial.Offset, Size: partial.Size}
}
