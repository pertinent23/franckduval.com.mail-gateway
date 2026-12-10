package imapserver

import "github.com/emersion/go-imap/v2"

// fetchBodySectionPayload describes an IMAP BODY section requested by FETCH.
type fetchBodySectionPayload struct {
	Specifier       imap.PartSpecifier `json:"specifier"`
	Part            []int              `json:"part,omitempty"`
	HeaderFields    []string           `json:"header_fields,omitempty"`
	HeaderFieldsNot []string           `json:"header_fields_not,omitempty"`
	Partial         *partialPayload    `json:"partial,omitempty"`
	Peek            bool               `json:"peek"`
}
