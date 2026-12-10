package delivery

// mimeBodyPart holds one content-type and body pair for a multipart email.
type mimeBodyPart struct {
	contentType string
	content     string
}
