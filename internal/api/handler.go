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
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"
)

// handler owns the API dependencies shared by the registered Gin endpoints.
type handler struct {
	registry subscriptionRegistry
	sender   delivery.Sender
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
	if err := handler.registry.Register(&subscription); err != nil {
		switch {
		case errors.Is(err, registry.ErrDuplicateID):
			context.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		case strings.Contains(err.Error(), "pattern"), strings.Contains(err.Error(), "required"):
			context.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		default:
			context.JSON(http.StatusInternalServerError, gin.H{"error": "persist subscription"})
		}
		return
	}
	context.JSON(http.StatusCreated, subscription)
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
	context.Status(http.StatusNoContent)
}

// send validates and delivers one outgoing email, returning only its success flag.
func (handler *handler) send(c *gin.Context) {
	var request delivery.Request
	if !decodeJSON(c, &request, 1<<20, gin.H{"success": false}) {
		return
	}
	sendContext, cancel := context.WithTimeout(c.Request.Context(), 25*time.Second)
	defer cancel()
	if err := handler.sender.Send(sendContext, request); err != nil {
		log.Printf("outbound email send failed: %v", err)
		c.JSON(http.StatusBadGateway, gin.H{"success": false})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true})
}
