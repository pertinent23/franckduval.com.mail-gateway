package smtpserver

// errReader simulates an io.Reader failure during SMTP DATA streaming.
type errReader struct {
	err error
}

// Read returns zero bytes alongside the configured error.
func (reader errReader) Read([]byte) (int, error) {
	return 0, reader.err
}
