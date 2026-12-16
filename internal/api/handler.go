package api

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/delivery"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/observer"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"
)

// handler owns the API dependencies shared by the registered Gin endpoints.
type handler struct {
	registry    subscriptionRegistry
	sender      delivery.Sender
	provisioner TLSCertificateProvisioner
	observers   ObserverAPI
}

// list serializes the current subscriptions as JSON.
func (handler *handler) list(context *gin.Context) {
	context.JSON(http.StatusOK, handler.registry.List())
}

// register validates and persists a new subscription from the request body.
func (handler *handler) register(context *gin.Context) {
	var subscription registry.Subscription
	if !decodeJSON(context, &subscription, 64<<10, gin.H{"error": "invalid JSON request"}) {
		return
	}
	if err := validateSubscriptionURLs(&subscription); err != nil {
		context.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := handler.registry.Validate(&subscription); err != nil {
		writeRegistryError(context, err)
		return
	}
	if handler.provisioner != nil {
		domain, err := registry.EmailDomainFromPattern(subscription.Pattern)
		if err != nil {
			context.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		if err := handler.provisioner.EnsureCertificate(domain); err != nil {
			log.Printf("provision TLS certificate for %s: %v", domain, err)
			context.JSON(http.StatusBadGateway, gin.H{"error": "provision TLS certificate"})
			return
		}
	}
	if err := handler.registry.Register(&subscription); err != nil {
		writeRegistryError(context, err)
		return
	}
	context.JSON(http.StatusCreated, subscription)
}

// update replaces the subscription identified by the URL path parameter.
func (handler *handler) update(context *gin.Context) {
	id := context.Param("id")
	if id == "" || strings.Contains(id, "/") {
		context.JSON(http.StatusBadRequest, gin.H{"error": "subscription ID is required"})
		return
	}

	var subscription registry.Subscription
	if !decodeJSON(context, &subscription, 64<<10, gin.H{"error": "invalid JSON request"}) {
		return
	}
	if subscription.ID != "" && subscription.ID != id {
		context.JSON(http.StatusBadRequest, gin.H{"error": "subscription ID must match the URL"})
		return
	}
	subscription.ID = id
	if err := validateSubscriptionURLs(&subscription); err != nil {
		context.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if !hasSubscription(handler.registry.List(), id) {
		context.JSON(http.StatusNotFound, gin.H{"error": registry.ErrSubscriptionIDNotFound.Error()})
		return
	}
	if handler.provisioner != nil {
		domain, err := registry.EmailDomainFromPattern(subscription.Pattern)
		if err != nil {
			context.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		if err := handler.provisioner.EnsureCertificate(domain); err != nil {
			log.Printf("provision TLS certificate for %s: %v", domain, err)
			context.JSON(http.StatusBadGateway, gin.H{"error": "provision TLS certificate"})
			return
		}
	}
	if err := handler.registry.Update(&subscription); err != nil {
		writeRegistryError(context, err)
		return
	}
	handler.retainCertificateDomains()
	context.JSON(http.StatusOK, subscription)
}

// writeRegistryError maps subscription validation and persistence errors to HTTP status codes.
func writeRegistryError(context *gin.Context, err error) {
	switch {
	case errors.Is(err, registry.ErrSubscriptionIDNotFound):
		context.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, registry.ErrDuplicateID):
		context.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case strings.Contains(err.Error(), "pattern"), strings.Contains(err.Error(), "required"):
		context.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	default:
		context.JSON(http.StatusInternalServerError, gin.H{"error": "persist subscription"})
	}
}

// hasSubscription reports whether subscriptions contains an entry with the given ID.
func hasSubscription(subscriptions []registry.Subscription, id string) bool {
	for _, subscription := range subscriptions {
		if subscription.ID == id {
			return true
		}
	}
	return false
}

// remove deletes the subscription identified by the URL path parameter.
func (handler *handler) remove(context *gin.Context) {
	id := context.Param("id")
	if id == "" || strings.Contains(id, "/") {
		context.JSON(http.StatusBadRequest, gin.H{"error": "subscription ID is required"})
		return
	}
	if err := handler.registry.Remove(id); err != nil {
		if errors.Is(err, registry.ErrSubscriptionIDNotFound) {
			context.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		context.JSON(http.StatusInternalServerError, gin.H{"error": "persist subscription removal"})
		return
	}
	handler.retainCertificateDomains()
	context.Status(http.StatusNoContent)
}

// retainCertificateDomains prunes cached TLS domains that are no longer referenced by any subscription.
func (handler *handler) retainCertificateDomains() {
	retainer, ok := handler.provisioner.(tlsDomainRetainer)
	if !ok {
		return
	}
	subscriptions := handler.registry.List()
	activeDomains := make([]string, 0, len(subscriptions))
	for _, subscription := range subscriptions {
		if domain, err := registry.EmailDomainFromPattern(subscription.Pattern); err == nil {
			activeDomains = append(activeDomains, domain)
		}
	}
	retainer.RetainDomains(activeDomains)
}

// send validates and delivers one outgoing email, returning only its success flag.
func (handler *handler) send(c *gin.Context) {
	var request delivery.Request
	if !decodeJSON(c, &request, 36<<20, gin.H{"success": false}) {
		return
	}
	sendContext, cancel := context.WithTimeout(c.Request.Context(), 60*time.Second)
	defer cancel()
	if err := handler.sender.Send(sendContext, request); err != nil {
		var validationErr *delivery.ValidationError
		if errors.As(err, &validationErr) {
			c.JSON(http.StatusBadRequest, gin.H{"success": false})
			return
		}
		log.Printf("outbound email send failed: %v", err)
		c.JSON(http.StatusBadGateway, gin.H{"success": false})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true})
}

func (handler *handler) listObservers(c *gin.Context) {
	c.JSON(http.StatusOK, handler.observers.List())
}

func (handler *handler) registerObserver(c *gin.Context) {
	var request observer.Observer
	if !decodeJSON(c, &request, 64<<10, gin.H{"error": "invalid JSON request"}) {
		return
	}
	request.State = ""
	request.StateMessage = ""
	request.UpdatedAt = time.Time{}
	request.Cursors = nil
	if err := handler.observers.Register(request); err != nil {
		writeObserverError(c, err)
		return
	}
	created, err := handler.observers.Get(request.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "load observer"})
		return
	}
	c.JSON(http.StatusCreated, created)
}

func (handler *handler) getObserver(c *gin.Context) {
	current, err := handler.observers.Get(c.Param("id"))
	if err != nil {
		writeObserverError(c, err)
		return
	}
	c.JSON(http.StatusOK, current)
}

func (handler *handler) removeObserver(c *gin.Context) {
	if err := handler.observers.Remove(c.Param("id")); err != nil {
		writeObserverError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (handler *handler) updateObserverCredentials(c *gin.Context) {
	var credentials observer.Credentials
	if !decodeJSON(c, &credentials, 16<<10, gin.H{"error": "invalid JSON request"}) {
		return
	}
	updateContext, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
	defer cancel()
	if err := handler.observers.UpdateCredentials(updateContext, c.Param("id"), credentials); err != nil {
		writeObserverError(c, err)
		return
	}
	current, err := handler.observers.Get(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "load observer"})
		return
	}
	c.JSON(http.StatusOK, current)
}

func (handler *handler) submitObserverRequest(c *gin.Context) {
	var request observer.OperationRequest
	if !decodeJSON(c, &request, 16<<10, gin.H{"error": "invalid JSON request"}) {
		return
	}
	if err := handler.observers.Submit(c.Param("id"), request); err != nil {
		writeObserverError(c, err)
		return
	}
	c.JSON(http.StatusAccepted, gin.H{
		"accepted":   true,
		"request_id": request.RequestID,
	})
}

func writeObserverError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, observer.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, observer.ErrExists):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, observer.ErrCredentialsRejected):
		c.JSON(http.StatusUnauthorized, gin.H{"error": "mailbox credentials rejected"})
	case strings.Contains(err.Error(), "observer is not active"):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case strings.Contains(err.Error(), "required"),
		strings.Contains(err.Error(), "must be"),
		strings.Contains(err.Error(), "provide exactly one"),
		strings.Contains(err.Error(), "between"):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	default:
		log.Printf("observer operation failed: %v", err)
		c.JSON(http.StatusBadGateway, gin.H{"error": "observer operation failed"})
	}
}
