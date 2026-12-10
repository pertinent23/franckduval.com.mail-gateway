package imapserver

import "github.com/emersion/go-imap/v2"

// fetchOptionsPayload serializes all IMAP FETCH fields and section selectors.
type fetchOptionsPayload struct {
	BodyStructure     *bodyStructurePayload       `json:"body_structure,omitempty"`
	Envelope          bool                        `json:"envelope"`
	Flags             bool                        `json:"flags"`
	InternalDate      bool                        `json:"internal_date"`
	RFC822Size        bool                        `json:"rfc822_size"`
	UID               bool                        `json:"uid"`
	BodySection       []fetchBodySectionPayload   `json:"body_section,omitempty"`
	BinarySection     []fetchBinarySectionPayload `json:"binary_section,omitempty"`
	BinarySectionSize []binarySectionSizePayload  `json:"binary_section_size,omitempty"`
	ModSeq            bool                        `json:"mod_seq"`
	ChangedSince      uint64                      `json:"changed_since"`
}

// marshalFetchOptions maps requested FETCH fields and MIME sections to JSON.
func marshalFetchOptions(options *imap.FetchOptions) fetchOptionsPayload {
	payload := fetchOptionsPayload{
		Envelope: options.Envelope, Flags: options.Flags,
		InternalDate: options.InternalDate, RFC822Size: options.RFC822Size,
		UID: options.UID, ModSeq: options.ModSeq, ChangedSince: options.ChangedSince,
	}
	if options.BodyStructure != nil {
		payload.BodyStructure = &bodyStructurePayload{Extended: options.BodyStructure.Extended}
	}
	for _, section := range options.BodySection {
		payload.BodySection = append(payload.BodySection, fetchBodySectionPayload{
			Specifier: section.Specifier, Part: section.Part,
			HeaderFields: section.HeaderFields, HeaderFieldsNot: section.HeaderFieldsNot,
			Partial: marshalPartial(section.Partial), Peek: section.Peek,
		})
	}
	for _, section := range options.BinarySection {
		payload.BinarySection = append(payload.BinarySection, fetchBinarySectionPayload{
			Part: section.Part, Partial: marshalPartial(section.Partial), Peek: section.Peek,
		})
	}
	for _, section := range options.BinarySectionSize {
		payload.BinarySectionSize = append(payload.BinarySectionSize, binarySectionSizePayload{Part: section.Part})
	}
	return payload
}
