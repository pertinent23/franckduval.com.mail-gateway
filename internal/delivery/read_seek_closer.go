package delivery

import "bytes"

// readSeekCloser adapts an in-memory byte slice to io.ReadCloser and io.Seeker
// so OCI's SubmitRawEmail SDK attaches and signs the binary MIME payload.
type readSeekCloser struct {
	*bytes.Reader
}

// Close satisfies io.Closer for an in-memory byte reader.
func (readSeekCloser) Close() error {
	return nil
}
