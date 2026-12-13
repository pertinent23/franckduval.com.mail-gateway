package autotls

import (
	"crypto"

	"github.com/go-acme/lego/v4/registration"
)

// acmeUser implements lego's registration.User interface for persistent ACME accounts.
type acmeUser struct {
	email        string
	privateKey   crypto.PrivateKey
	registration *registration.Resource
}

// GetEmail returns the optional contact email configured for the ACME account.
func (user *acmeUser) GetEmail() string {
	return user.email
}

// GetRegistration returns the ACME registration resource once registered.
func (user *acmeUser) GetRegistration() *registration.Resource {
	return user.registration
}

// GetPrivateKey returns the ACME account signing key.
func (user *acmeUser) GetPrivateKey() crypto.PrivateKey {
	return user.privateKey
}
