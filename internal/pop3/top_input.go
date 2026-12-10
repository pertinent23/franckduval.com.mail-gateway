package pop3

// TopInput selects a message and the number of body lines returned by TOP.
type TopInput struct {
	ID    int `json:"id"`
	Lines int `json:"lines"`
}
