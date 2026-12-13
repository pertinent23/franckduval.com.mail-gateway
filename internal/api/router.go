package api

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/delivery"
)

// TLSCertificateProvisioner provisions TLS certificates for subscription domains.
type TLSCertificateProvisioner interface {
	EnsureCertificate(domain string) error
}

// tlsDomainRetainer is optionally implemented by a TLS provisioner to prune removed domains.
type tlsDomainRetainer interface {
	RetainDomains(activeDomains []string)
}

// NewRouter creates the unauthenticated Gin API for subscriptions and email sending.
func NewRouter(subscriptions subscriptionRegistry, sender delivery.Sender) (*gin.Engine, error) {
	return NewRouterWithTLSProvisioner(subscriptions, sender, nil)
}

// NewRouterWithTLSProvisioner creates the API and provisions a domain certificate
// before persisting a subscription create or update.
func NewRouterWithTLSProvisioner(
	subscriptions subscriptionRegistry,
	sender delivery.Sender,
	provisioner TLSCertificateProvisioner,
) (*gin.Engine, error) {
	if subscriptions == nil {
		return nil, errors.New("subscription registry is required")
	}
	if sender == nil {
		return nil, errors.New("mail sender is required")
	}

	apiHandler := &handler{registry: subscriptions, sender: sender, provisioner: provisioner}
	router := gin.New()
	_ = router.SetTrustedProxies(nil)
	router.Use(gin.Logger(), gin.Recovery())
	router.GET("/healthz", func(context *gin.Context) {
		context.Status(http.StatusNoContent)
	})
	router.GET("/v1/subscriptions", apiHandler.list)
	router.POST("/v1/subscriptions", apiHandler.register)
	router.PUT("/v1/subscriptions/:id", apiHandler.update)
	router.DELETE("/v1/subscriptions/:id", apiHandler.remove)
	router.POST("/v1/send", apiHandler.send)
	return router, nil
}
