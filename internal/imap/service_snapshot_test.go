package imapserver

// serviceSnapshot stores callback details captured by the test service.
type serviceSnapshot struct {
	authEndpoint string
	authProtocol string
	authEmail    string
	authUsername string
	authPassword string
	endpoint     string
	protocol     string
	email        string
	operation    string
}
