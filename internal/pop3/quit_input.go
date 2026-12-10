package pop3

// QuitInput lists messages to delete when the POP3 session commits with QUIT.
type QuitInput struct {
	DeletedIDs []int `json:"deleted_ids"`
}
