package imapserver

// copyResponse reports the source and destination UIDs after a mailbox copy.
type copyResponse struct {
	UIDValidity uint32   `json:"uid_validity"`
	SourceUIDs  []uint32 `json:"source_uids"`
	DestUIDs    []uint32 `json:"dest_uids"`
}
