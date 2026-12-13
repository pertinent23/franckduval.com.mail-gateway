package autotls

// certificateState stores an issued PEM certificate bundle and key for renewal.
type certificateState struct {
	CADirURL      string `json:"ca_dir_url,omitempty"`
	Domain        string `json:"domain"`
	CertURL       string `json:"cert_url"`
	CertStableURL string `json:"cert_stable_url"`
	PrivateKey    []byte `json:"private_key"`
	Certificate   []byte `json:"certificate"`
}
