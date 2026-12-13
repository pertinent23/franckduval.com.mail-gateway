package autotls

import "github.com/go-acme/lego/v4/registration"

// accountState is the persisted representation of an ACME account for one CA directory.
type accountState struct {
	CADirURL     string                 `json:"ca_dir_url,omitempty"`
	Email        string                 `json:"email"`
	PrivateKey   []byte                 `json:"private_key"`
	Registration *registration.Resource `json:"registration,omitempty"`
}
