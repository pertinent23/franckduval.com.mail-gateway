package registry

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

var (
	// ErrSubscriptionNotFound means no registered pattern matched the address.
	ErrSubscriptionNotFound = errors.New("no matching subscription found")
	// ErrDuplicateID means a subscription with the same ID is already registered.
	ErrDuplicateID = errors.New("subscription ID already exists")
	// ErrSubscriptionIDNotFound means no subscription has the requested ID.
	ErrSubscriptionIDNotFound = errors.New("subscription ID not found")
)

// Registry stores subscriptions in registration order and optionally persists them.
type Registry struct {
	mu            sync.RWMutex
	subscriptions []*Subscription
	filePath      string
}

// NewRegistry creates an in-memory subscription registry.
func NewRegistry() *Registry {
	return &Registry{}
}

// Load reads and validates subscriptions from a JSON file, or starts empty if absent.
func Load(filePath string) (*Registry, error) {
	registry := &Registry{filePath: filePath}

	file, err := os.Open(filePath)
	if errors.Is(err, os.ErrNotExist) {
		return registry, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open subscriptions file: %w", err)
	}
	defer file.Close()

	var subscriptions []*Subscription
	decoder := json.NewDecoder(file)
	if err := decoder.Decode(&subscriptions); err != nil {
		if errors.Is(err, io.EOF) {
			return registry, nil
		}
		return nil, fmt.Errorf("decode subscriptions file: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("decode subscriptions file: unexpected trailing content")
	}

	ids := make(map[string]struct{}, len(subscriptions))
	for _, subscription := range subscriptions {
		if err := compile(subscription); err != nil {
			return nil, fmt.Errorf("invalid subscription in file: %w", err)
		}
		if _, exists := ids[subscription.ID]; exists {
			return nil, fmt.Errorf("invalid subscription in file: %w", ErrDuplicateID)
		}
		ids[subscription.ID] = struct{}{}
	}
	registry.subscriptions = subscriptions
	return registry, nil
}

// Validate checks that a subscription has valid fields, a valid regexp, and a unique ID.
func (registry *Registry) Validate(subscription *Subscription) error {
	if subscription == nil {
		return errors.New("subscription is required")
	}
	candidate := *subscription
	if err := compile(&candidate); err != nil {
		return err
	}

	registry.mu.RLock()
	defer registry.mu.RUnlock()

	for _, existing := range registry.subscriptions {
		if existing.ID == candidate.ID {
			return ErrDuplicateID
		}
	}
	return nil
}

// Register appends a uniquely identified subscription and persists the new state.
func (registry *Registry) Register(subscription *Subscription) error {
	if err := compile(subscription); err != nil {
		return err
	}

	registry.mu.Lock()
	defer registry.mu.Unlock()

	for _, existing := range registry.subscriptions {
		if existing.ID == subscription.ID {
			return ErrDuplicateID
		}
	}
	registered := *subscription
	updated := append(append([]*Subscription(nil), registry.subscriptions...), &registered)
	if err := registry.save(updated); err != nil {
		return err
	}
	registry.subscriptions = updated
	return nil
}

// Update replaces a subscription in place and persists it atomically.
func (registry *Registry) Update(subscription *Subscription) error {
	if subscription == nil {
		return errors.New("subscription is required")
	}
	updatedSubscription := *subscription
	if err := compile(&updatedSubscription); err != nil {
		return err
	}

	registry.mu.Lock()
	defer registry.mu.Unlock()

	index := -1
	for currentIndex, existing := range registry.subscriptions {
		if existing.ID == updatedSubscription.ID {
			index = currentIndex
			break
		}
	}
	if index < 0 {
		return ErrSubscriptionIDNotFound
	}

	updated := append([]*Subscription(nil), registry.subscriptions...)
	updated[index] = &updatedSubscription
	if err := registry.save(updated); err != nil {
		return err
	}
	registry.subscriptions = updated
	return nil
}

// Match returns the first registered subscription whose pattern matches email.
// Email domains are normalized case-insensitively across ASCII/IDNA and Unicode forms.
func (registry *Registry) Match(email string) (*Subscription, error) {
	candidates := emailMatchCandidates(email)

	registry.mu.RLock()
	defer registry.mu.RUnlock()

	for _, subscription := range registry.subscriptions {
		for _, candidate := range candidates {
			if subscription.regex.MatchString(candidate) {
				return subscription, nil
			}
		}
	}
	return nil, ErrSubscriptionNotFound
}

// List returns a copy of the subscriptions without their compiled regexps.
func (registry *Registry) List() []Subscription {
	registry.mu.RLock()
	defer registry.mu.RUnlock()

	subscriptions := make([]Subscription, len(registry.subscriptions))
	for index, subscription := range registry.subscriptions {
		subscriptions[index] = *subscription
		subscriptions[index].regex = nil
	}
	return subscriptions
}

// Remove deletes a subscription by ID and persists the updated registry.
func (registry *Registry) Remove(id string) error {
	registry.mu.Lock()
	defer registry.mu.Unlock()

	index := -1
	for i, subscription := range registry.subscriptions {
		if subscription.ID == id {
			index = i
			break
		}
	}
	if index < 0 {
		return ErrSubscriptionIDNotFound
	}

	updated := append([]*Subscription(nil), registry.subscriptions[:index]...)
	updated = append(updated, registry.subscriptions[index+1:]...)
	if err := registry.save(updated); err != nil {
		return err
	}
	registry.subscriptions = updated
	return nil
}

// save atomically replaces the persisted JSON registry when a file path is configured.
func (registry *Registry) save(subscriptions []*Subscription) error {
	if registry.filePath == "" {
		return nil
	}

	data, err := json.MarshalIndent(subscriptions, "", "  ")
	if err != nil {
		return fmt.Errorf("encode subscriptions: %w", err)
	}

	file, err := os.CreateTemp(filepath.Dir(registry.filePath), ".subscriptions-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary subscriptions file: %w", err)
	}
	tempPath := file.Name()
	defer os.Remove(tempPath)

	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return fmt.Errorf("set subscriptions file permissions: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return fmt.Errorf("write subscriptions file: %w", err)
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return fmt.Errorf("sync subscriptions file: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close subscriptions file: %w", err)
	}
	if err := os.Rename(tempPath, registry.filePath); err != nil {
		return fmt.Errorf("replace subscriptions file: %w", err)
	}
	return nil
}
