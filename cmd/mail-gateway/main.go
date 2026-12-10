package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/api"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/backend"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/delivery"
	imapgateway "github.com/pertinent23/franckduval.com.mail-gateway/internal/imap"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/pop3"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"
	smtpserver "github.com/pertinent23/franckduval.com.mail-gateway/internal/smtp"
)

// main runs the gateway and reports startup or unexpected listener failures.
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

// run configures protocol servers, opens listeners, and coordinates graceful shutdown.
func run() error {
	tlsConfig, err := loadTLSConfig(os.Getenv("TLS_CERT_FILE"), os.Getenv("TLS_KEY_FILE"))
	if err != nil {
		return err
	}
	if tlsConfig == nil {
		log.Print("TLS certificate and key are unavailable; SMTPS, IMAPS, POP3S, STARTTLS, and STLS are disabled")
	}

	subscriptionsPath := os.Getenv("SUBSCRIPTIONS_FILE")
	if subscriptionsPath == "" {
		subscriptionsPath = "subscriptions.json"
	}
	subscriptions, err := registry.Load(subscriptionsPath)
	if err != nil {
		return fmt.Errorf("load subscriptions: %w", err)
	}

	httpTimeout := 15 * time.Second
	client := backend.NewClient(httpTimeout)
	smtpService := smtpserver.NewServer(subscriptions, client)
	smtpService.Domain = env("SMTP_DOMAIN", "mail-gateway")
	smtpService.TLSConfig = tlsConfig
	imapService := imapgateway.NewServer(subscriptions, client, tlsConfig)
	pop3Service := pop3.NewServer(subscriptions, client, pop3.Config{TLSConfig: tlsConfig})

	if os.Getenv("GIN_MODE") == "" {
		gin.SetMode(gin.ReleaseMode)
	}
	apiHandler, err := api.NewRouter(subscriptions, delivery.Service{})
	if err != nil {
		return err
	}
	httpService := &http.Server{
		Handler:           apiHandler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	listeners := make([]listener, 0, 7)
	addTCP := func(name, address string, serve func(net.Listener) error) error {
		ln, err := net.Listen("tcp", address)
		if err != nil {
			return fmt.Errorf("listen %s on %s: %w", name, address, err)
		}
		listeners = append(listeners, listener{name: name, net: ln, serve: serve})
		return nil
	}
	addTLS := func(name, address string, serve func(net.Listener) error) error {
		ln, err := tls.Listen("tcp", address, tlsConfig)
		if err != nil {
			return fmt.Errorf("listen %s on %s: %w", name, address, err)
		}
		listeners = append(listeners, listener{name: name, net: ln, serve: serve})
		return nil
	}

	smtpListenerName := "SMTP"
	imapListenerName := "IMAP"
	pop3ListenerName := "POP3"
	if tlsConfig != nil {
		smtpListenerName += "/STARTTLS"
		imapListenerName += "/STARTTLS"
		pop3ListenerName += "/STLS"
	}
	if err := addTCP(smtpListenerName, env("SMTP_ADDR", ":25"), smtpService.Serve); err != nil {
		closeListeners(listeners)
		return err
	}
	if err := addTCP(imapListenerName, env("IMAP_ADDR", ":143"), imapService.Serve); err != nil {
		closeListeners(listeners)
		return err
	}
	if err := addTCP(pop3ListenerName, env("POP3_ADDR", ":110"), pop3Service.Serve); err != nil {
		closeListeners(listeners)
		return err
	}
	if tlsConfig != nil {
		if err := addTLS("SMTPS", env("SMTPS_ADDR", ":465"), smtpService.Serve); err != nil {
			closeListeners(listeners)
			return err
		}
		if err := addTLS("IMAPS", env("IMAPS_ADDR", ":993"), imapService.Serve); err != nil {
			closeListeners(listeners)
			return err
		}
		if err := addTLS("POP3S", env("POP3S_ADDR", ":995"), pop3Service.Serve); err != nil {
			closeListeners(listeners)
			return err
		}
	}
	httpAPIAddr := env("HTTP_API_ADDR", env("SUBSCRIPTION_API_ADDR", ":8080"))
	if err := addTCP("HTTP API", httpAPIAddr, httpService.Serve); err != nil {
		closeListeners(listeners)
		return err
	}

	for _, current := range listeners {
		log.Printf("%s listening on %s", current.name, current.net.Addr())
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errorsChannel := make(chan error, len(listeners))
	for _, current := range listeners {
		current := current
		go func() {
			errorsChannel <- current.serve(current.net)
		}()
	}

	select {
	case <-ctx.Done():
		log.Print("shutdown requested")
	case err := <-errorsChannel:
		if err != nil && !errors.Is(err, net.ErrClosed) {
			closeListeners(listeners)
			return fmt.Errorf("protocol server stopped unexpectedly: %w", err)
		}
	}

	shutdownContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := smtpService.Shutdown(shutdownContext); err != nil {
		log.Printf("SMTP shutdown: %v", err)
	}
	if err := imapService.Close(); err != nil {
		log.Printf("IMAP shutdown: %v", err)
	}
	if err := httpService.Shutdown(shutdownContext); err != nil {
		log.Printf("HTTP API shutdown: %v", err)
	}
	closeListeners(listeners)
	return nil
}

// env returns the environment value or its supplied fallback.
func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

// closeListeners closes all listeners and logs errors other than normal shutdown.
func closeListeners(listeners []listener) {
	for _, current := range listeners {
		if err := current.net.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Printf("close %s listener: %v", current.name, err)
		}
	}
}
