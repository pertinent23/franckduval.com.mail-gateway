package backend

// authenticationResponse contains the subscriber's authentication decision.
type authenticationResponse struct {
	Authenticated *bool  `json:"authenticated"`
	Error         string `json:"error"`
}
