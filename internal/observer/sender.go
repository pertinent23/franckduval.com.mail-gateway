package observer

import (
	"context"
	"errors"
	"log"
	"net/mail"
	"strings"

	"github.com/pertinent23/franckduval.com.mail-gateway/internal/delivery"
)

type RoutingSender struct {
	Observers *Manager
	Fallback  delivery.Sender
}

func (sender RoutingSender) Send(ctx context.Context, request delivery.Request) error {
	if sender.Observers == nil || sender.Fallback == nil {
		return errors.New("observer routing sender is not configured")
	}
	address, err := mail.ParseAddress(request.Data.From)
	if err != nil {
		return sender.Fallback.Send(ctx, request)
	}
	current, matched := sender.Observers.matchAddress(address.Address)
	if !matched {
		return sender.Fallback.Send(ctx, request)
	}
	if current.State != StateActive {
		return errors.New("sender observer is not active")
	}
	credentials, err := sender.Observers.registry.Credentials(current.ID)
	if err != nil {
		return err
	}
	if err := delivery.SendExternalSMTP(ctx, delivery.ExternalSMTPConfig{
		Host: current.SMTP.Host, Port: current.SMTP.Port, Security: string(current.SMTP.Security),
		Username: credentials.Username, Password: credentials.Password, AccessToken: credentials.AccessToken,
	}, request.Data); err != nil {
		if isAuthenticationError(err) {
			if stateErr := sender.Observers.registry.SetState(
				current.ID,
				StateCredentialsNeeded,
				safeError(err),
			); stateErr != nil {
				log.Printf("persist observer %s SMTP credential failure: %v", current.ID, stateErr)
			}
			sender.Observers.notifyService(current.ID, "OBSERVER_STATE", map[string]any{
				"observer_id": current.ID,
				"state":       StateCredentialsNeeded,
				"message":     "SMTP credentials rejected",
			})
		}
		return err
	}
	return nil
}

func (manager *Manager) matchAddress(email string) (Observer, bool) {
	normalized := strings.ToLower(email)
	for _, current := range manager.registry.List() {
		if normalizedEmail(current.Email) == normalized {
			return current, true
		}
	}
	return Observer{}, false
}
