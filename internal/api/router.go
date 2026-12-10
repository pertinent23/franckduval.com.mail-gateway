package api

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/delivery"
)

// NewRouter creates the unauthenticated Gin API for subscriptions and email sending.
func NewRouter(subscriptions subscriptionRegistry, sender delivery.Sender) (*gin.Engine, error) {
	if subscriptions == nil {
		return nil, errors.New("subscription registry is required")
	}
	if sender == nil {
		return nil, errors.New("mail sender is required")
	}

	apiHandler := &handler{registry: subscriptions, sender: sender}
	router := gin.New()
	router.Use(gin.Logger(), gin.Recovery())
	router.GET("/healthz", func(context *gin.Context) {
		context.Status(http.StatusNoContent)
	})
	router.GET("/v1/subscriptions", apiHandler.list)
	router.POST("/v1/subscriptions", apiHandler.register)
	router.DELETE("/v1/subscriptions/:id", apiHandler.remove)
	router.POST("/v1/send", apiHandler.send)
	return router, nil
}
