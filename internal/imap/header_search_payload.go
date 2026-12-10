package imapserver

// headerSearchPayload represents one header-name and value search condition.
type headerSearchPayload struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}
