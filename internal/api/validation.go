package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/gin-gonic/gin"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"
)

// validateSubscriptionURLs checks that every subscriber callback is an absolute HTTP URL.
func validateSubscriptionURLs(subscription *registry.Subscription) error {
	urls := []callbackEndpoint{
		{name: "inbound_url", value: subscription.InboundURL},
		{name: "auth_url", value: subscription.AuthURL},
		{name: "mailbox_url", value: subscription.MailboxURL},
	}
	if subscription.OutboundURL != "" {
		urls = append(urls, callbackEndpoint{name: "outbound_url", value: subscription.OutboundURL})
	}
	for _, endpoint := range urls {
		if endpoint.value == "" {
			return fmt.Errorf("%s is required", endpoint.name)
		}
		parsed, err := url.ParseRequestURI(endpoint.value)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") ||
			parsed.Host == "" || parsed.User != nil {
			return fmt.Errorf("%s must be an absolute HTTP or HTTPS URL", endpoint.name)
		}
	}
	return nil
}

// decodeJSON enforces a body limit, rejects unknown fields, and permits one JSON value only.
func decodeJSON(context *gin.Context, destination any, maxBytes int64, failure any) bool {
	context.Request.Body = http.MaxBytesReader(context.Writer, context.Request.Body, maxBytes)
	decoder := json.NewDecoder(context.Request.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		context.AbortWithStatusJSON(http.StatusBadRequest, failure)
		return false
	}
	if err := ensureSingleJSONValue(decoder); err != nil {
		context.AbortWithStatusJSON(http.StatusBadRequest, failure)
		return false
	}
	return true
}

// ensureSingleJSONValue rejects trailing JSON values or malformed trailing input.
func ensureSingleJSONValue(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}
