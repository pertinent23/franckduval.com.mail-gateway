package delivery

// OCIConfig contains the API-key credentials and sender compartment for OCI.
type OCIConfig struct {
	TenancyOCID          string `json:"tenancy_ocid"`
	UserOCID             string `json:"user_ocid"`
	Region               string `json:"region"`
	Fingerprint          string `json:"fingerprint"`
	PrivateKey           string `json:"private_key"`
	PrivateKeyPassphrase string `json:"private_key_passphrase"`
	CompartmentOCID      string `json:"compartment_ocid"`
}
