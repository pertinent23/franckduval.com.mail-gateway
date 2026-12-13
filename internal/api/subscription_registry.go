package api

import "github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"

// subscriptionRegistry is the registry behavior required by the HTTP routes.
type subscriptionRegistry interface {
	Validate(*registry.Subscription) error
	Register(*registry.Subscription) error
	Update(*registry.Subscription) error
	Remove(id string) error
	List() []registry.Subscription
}
