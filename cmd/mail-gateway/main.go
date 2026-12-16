package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/emersion/go-smtp"
	"github.com/gin-gonic/gin"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/api"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/autotls"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/backend"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/delivery"
	imapgateway "github.com/pertinent23/franckduval.com.mail-gateway/internal/imap"
	mailobserver "github.com/pertinent23/franckduval.com.mail-gateway/internal/observer"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/pop3"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"
	smtpserver "github.com/pertinent23/franckduval.com.mail-gateway/internal/smtp"
	"golang.org/x/net/netutil"
)

const (
	defaultSMTPMaxConns = 128
	defaultMailMaxConns = 512
	shutdownTimeout     = 15 * time.Second
)

// main runs the gateway or executes the local container health probe.
func main() {
	if len(os.Args) > 1 && (os.Args[1] == "-healthcheck" || os.Args[1] == "--healthcheck") {
		if err := runHealthcheck(); err != nil {
			log.Fatal(err)
		}
		return
	}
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

	subscriptionsPath := env("SUBSCRIPTIONS_FILE", "subscriptions.json")
	subscriptions, err := registry.Load(subscriptionsPath)
	if err != nil {
		return fmt.Errorf("load subscriptions: %w", err)
	}
	observerKey, err := loadObserverEncryptionKey(os.Getenv("OBSERVER_CREDENTIALS_KEY"))
	if err != nil {
		return err
	}
	observersPath := env("OBSERVERS_FILE", "observers.json")
	observerRegistry, err := mailobserver.NewRegistry(observersPath, observerKey)
	if err != nil {
		return fmt.Errorf("load observers: %w", err)
	}
	observerManager, err := mailobserver.NewManager(observerRegistry, mailobserver.NewNetworkConnector(), 15*time.Second)
	if err != nil {
		return fmt.Errorf("initialize observer manager: %w", err)
	}

	var certificateManager *autotls.Manager
	if dnsAPIFile := os.Getenv("DNS_API_FILE"); dnsAPIFile != "" {
		certificateDirectory := env("TLS_CERT_DIR", "certs")
		certificateManager, err = autotls.NewManager(
			dnsAPIFile,
			certificateDirectory,
			os.Getenv("ACME_EMAIL"),
			os.Getenv("ACME_DIRECTORY_URL"),
		)
		if err != nil {
			return fmt.Errorf("initialize automatic TLS certificates: %w", err)
		}
		for _, subscription := range subscriptions.List() {
			domain, err := registry.EmailDomainFromPattern(subscription.Pattern)
			if err != nil {
				return fmt.Errorf("subscription %q cannot be used with automatic TLS: %w", subscription.ID, err)
			}
			if err := certificateManager.EnsureCertificate(domain); err != nil {
				return fmt.Errorf("provision TLS certificate for %s: %w", domain, err)
			}
		}
		if tlsConfig == nil {
			tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		fallbackCertificate := firstCertificate(tlsConfig)
		baseTLSConfig := tlsConfig.Clone()
		tlsConfig.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			certificate, err := certificateManager.GetCertificate(hello)
			if err != nil && fallbackCertificate != nil {
				certificate = fallbackCertificate
				err = nil
			}
			if err != nil {
				return nil, err
			}
			dynamicTLSConfig := baseTLSConfig.Clone()
			dynamicTLSConfig.Certificates = []tls.Certificate{*certificate}
			dynamicTLSConfig.GetCertificate = nil
			dynamicTLSConfig.GetConfigForClient = nil
			return dynamicTLSConfig, nil
		}
	}
	if tlsConfig == nil {
		log.Print("TLS certificate and key are unavailable; SMTP submission, SMTPS, IMAPS, POP3S, STARTTLS, and STLS are disabled")
	}

	httpTimeout := 30 * time.Second
	client := backend.NewClient(httpTimeout)
	smtpService := smtpserver.NewServer(subscriptions, client)
	smtpService.Domain = env("SMTP_DOMAIN", "mail-gateway")
	smtpService.TLSConfig = tlsConfig
	smtpSubmissionService := smtpserver.NewSubmissionServer(subscriptions, client)
	smtpSubmissionService.Domain = env("SMTP_DOMAIN", "mail-gateway")
	smtpSubmissionService.TLSConfig = tlsConfig
	imapService := imapgateway.NewServer(subscriptions, client, tlsConfig)
	pop3Service := pop3.NewServer(subscriptions, client, pop3.Config{TLSConfig: tlsConfig})

	if os.Getenv("GIN_MODE") == "" {
		gin.SetMode(gin.ReleaseMode)
	}
	var tlsProvisioner api.TLSCertificateProvisioner
	if certificateManager != nil {
		tlsProvisioner = certificateManager
	}
	apiHandler, err := api.NewRouterWithServices(
		subscriptions,
		mailobserver.RoutingSender{Observers: observerManager, Fallback: delivery.Service{}},
		tlsProvisioner,
		observerManager,
	)
	if err != nil {
		return err
	}
	httpService := &http.Server{
		Handler:           apiHandler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      4 * time.Minute,
		IdleTimeout:       60 * time.Second,
	}

	smtpMaxConns := envPositiveInt("SMTP_MAX_CONNS", defaultSMTPMaxConns)
	mailMaxConns := envPositiveInt("MAIL_MAX_CONNS", defaultMailMaxConns)

	listeners := make([]listener, 0, 8)
	addTCP := func(name, address string, maxConns int, serve func(net.Listener) error) error {
		ln, err := net.Listen("tcp", address)
		if err != nil {
			return fmt.Errorf("listen %s on %s: %w", name, address, err)
		}
		if maxConns > 0 {
			ln = netutil.LimitListener(ln, maxConns)
		}
		listeners = append(listeners, listener{name: name, net: ln, serve: serve})
		return nil
	}
	addTLS := func(name, address string, maxConns int, serve func(net.Listener) error) error {
		rawLn, err := net.Listen("tcp", address)
		if err != nil {
			return fmt.Errorf("listen %s on %s: %w", name, address, err)
		}
		ln := rawLn
		if maxConns > 0 {
			ln = netutil.LimitListener(ln, maxConns)
		}
		tlsLn := tls.NewListener(ln, tlsConfig)
		listeners = append(listeners, listener{name: name, net: tlsLn, serve: serve})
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
	if err := addTCP(smtpListenerName, env("SMTP_ADDR", ":25"), smtpMaxConns, smtpService.Serve); err != nil {
		closeListeners(listeners)
		return err
	}
	if tlsConfig != nil {
		if err := addTCP("SMTP Submission/STARTTLS", env("SMTP_SUBMISSION_ADDR", ":587"), smtpMaxConns, smtpSubmissionService.Serve); err != nil {
			closeListeners(listeners)
			return err
		}
	}
	if err := addTCP(imapListenerName, env("IMAP_ADDR", ":143"), mailMaxConns, imapService.Serve); err != nil {
		closeListeners(listeners)
		return err
	}
	if err := addTCP(pop3ListenerName, env("POP3_ADDR", ":110"), mailMaxConns, pop3Service.Serve); err != nil {
		closeListeners(listeners)
		return err
	}
	if tlsConfig != nil {
		if err := addTLS("SMTPS", env("SMTPS_ADDR", ":465"), smtpMaxConns, smtpSubmissionService.Serve); err != nil {
			closeListeners(listeners)
			return err
		}
		if err := addTLS("IMAPS", env("IMAPS_ADDR", ":993"), mailMaxConns, imapService.Serve); err != nil {
			closeListeners(listeners)
			return err
		}
		if err := addTLS("POP3S", env("POP3S_ADDR", ":995"), mailMaxConns, pop3Service.Serve); err != nil {
			closeListeners(listeners)
			return err
		}
	}
	httpAPIAddr := env("HTTP_API_ADDR", env("SUBSCRIPTION_API_ADDR", ":8080"))
	if err := addTCP("HTTP API", httpAPIAddr, 0, httpService.Serve); err != nil {
		closeListeners(listeners)
		return err
	}

	for _, current := range listeners {
		log.Printf("%s listening on %s", current.name, current.net.Addr())
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	observerManager.Start(ctx)
	if certificateManager != nil {
		go certificateManager.RunRenewal(ctx)
	}

	errorsChannel := make(chan error, len(listeners))
	for _, current := range listeners {
		current := current
		go func() {
			errorsChannel <- current.serve(current.net)
		}()
	}

	var fatalErr error
	select {
	case <-ctx.Done():
		log.Print("shutdown requested")
	case err := <-errorsChannel:
		if err != nil && !isExpectedShutdownError(err) {
			fatalErr = fmt.Errorf("protocol server stopped unexpectedly: %w", err)
		}
	}

	shutdownContext, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	observerManager.Close()

	var shutdownGroup sync.WaitGroup
	shutdownGroup.Add(5)
	go func() {
		defer shutdownGroup.Done()
		if err := smtpService.Shutdown(shutdownContext); err != nil && !isExpectedShutdownError(err) {
			log.Printf("SMTP shutdown: %v", err)
		}
	}()
	go func() {
		defer shutdownGroup.Done()
		if err := smtpSubmissionService.Shutdown(shutdownContext); err != nil && !isExpectedShutdownError(err) {
			log.Printf("SMTP submission shutdown: %v", err)
		}
	}()
	go func() {
		defer shutdownGroup.Done()
		if err := pop3Service.Shutdown(shutdownContext); err != nil && !isExpectedShutdownError(err) {
			log.Printf("POP3 shutdown: %v", err)
		}
	}()
	go func() {
		defer shutdownGroup.Done()
		if err := httpService.Shutdown(shutdownContext); err != nil && !isExpectedShutdownError(err) {
			log.Printf("HTTP API shutdown: %v", err)
		}
	}()
	go func() {
		defer shutdownGroup.Done()
		if err := imapService.Close(); err != nil && !isExpectedShutdownError(err) {
			log.Printf("IMAP shutdown: %v", err)
		}
	}()
	shutdownGroup.Wait()
	closeListeners(listeners)
	return fatalErr
}

func loadObserverEncryptionKey(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	key, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(key) != 32 {
		return nil, errors.New("OBSERVER_CREDENTIALS_KEY must be base64-encoded 32-byte key material")
	}
	return key, nil
}

// runHealthcheck probes the local HTTP API /healthz endpoint for Docker/Swarm health monitoring.
func runHealthcheck() error {
	httpAPIAddr := env("HTTP_API_ADDR", env("SUBSCRIPTION_API_ADDR", ":8080"))
	targetURL, err := healthcheckURL(httpAPIAddr)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 3 * time.Second}
	response, err := client.Get(targetURL)
	if err != nil {
		return fmt.Errorf("healthcheck request failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return fmt.Errorf("unexpected healthcheck status %d", response.StatusCode)
	}
	return nil
}

// healthcheckURL builds a loopback /healthz URL from a configured listen address.
func healthcheckURL(listenAddr string) (string, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil {
		return "", fmt.Errorf("invalid HTTP_API_ADDR %q: %w", listenAddr, err)
	}
	if port == "" {
		return "", fmt.Errorf("missing port in HTTP_API_ADDR %q", listenAddr)
	}
	switch host {
	case "", "0.0.0.0", "::":
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/healthz", nil
}

// isExpectedShutdownError reports whether err indicates an intentional listener or server close.
func isExpectedShutdownError(err error) bool {
	return errors.Is(err, net.ErrClosed) ||
		errors.Is(err, http.ErrServerClosed) ||
		errors.Is(err, smtp.ErrServerClosed)
}

// firstCertificate returns the first static certificate configured on a tls.Config, if any.
func firstCertificate(config *tls.Config) *tls.Certificate {
	if config == nil || len(config.Certificates) == 0 {
		return nil
	}
	return &config.Certificates[0]
}

// env returns the environment value or its supplied fallback.
func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

// envPositiveInt parses a positive integer environment variable or returns fallback.
func envPositiveInt(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}

// closeListeners closes all listeners and logs errors other than normal shutdown.
func closeListeners(listeners []listener) {
	for _, current := range listeners {
		if err := current.net.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Printf("close %s listener: %v", current.name, err)
		}
	}
}
