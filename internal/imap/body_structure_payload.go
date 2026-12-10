package imapserver

// bodyStructurePayload records whether an extended IMAP body structure is requested.
type bodyStructurePayload struct {
	Extended bool `json:"extended"`
}
