package registry

import (
	"errors"
	"fmt"
	"path/filepath"
	"testing"
)

// TestRegisterPersistsAndLoadsSubscription verifies durable registration and reload.
func TestRegisterPersistsAndLoadsSubscription(t *testing.T) {
	filePath := filepath.Join(t.TempDir(), "subscriptions.json")
	registry, err := Load(filePath)
	if err != nil {
		t.Fatal(err)
	}

	subscription := &Subscription{
		ID:         "billing",
		Pattern:    `^billing@example\.com$`,
		InboundURL: "https://billing.example.test/inbound",
	}
	if err := registry.Register(subscription); err != nil {
		t.Fatal(err)
	}

	loaded, err := Load(filePath)
	if err != nil {
		t.Fatal(err)
	}
	match, err := loaded.Match("billing@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if match.ID != subscription.ID {
		t.Fatalf("Match() ID = %q, want %q", match.ID, subscription.ID)
	}
	if _, err := loaded.Match("other@example.com"); !errors.Is(err, ErrSubscriptionNotFound) {
		t.Fatalf("Match() error = %v, want %v", err, ErrSubscriptionNotFound)
	}
}

// TestRegisterAllowsMoreThanTenAndRejectsDuplicateIDs checks the unbounded registry and uniqueness rule.
func TestRegisterAllowsMoreThanTenAndRejectsDuplicateIDs(t *testing.T) {
	registry, err := Load(filepath.Join(t.TempDir(), "subscriptions.json"))
	if err != nil {
		t.Fatal(err)
	}

	for index := 0; index < 12; index++ {
		err := registry.Register(&Subscription{
			ID:      fmt.Sprintf("subscriber-%d", index),
			Pattern: fmt.Sprintf("^subscriber-%d@example\\.com$", index),
		})
		if err != nil {
			t.Fatalf("Register() #%d: %v", index+1, err)
		}
	}
	if got := len(registry.List()); got != 12 {
		t.Fatalf("List() length = %d, want 12", got)
	}

	if err := registry.Register(&Subscription{ID: "subscriber-0", Pattern: ".*"}); !errors.Is(err, ErrDuplicateID) {
		t.Fatalf("Register() error = %v, want %v", err, ErrDuplicateID)
	}
}

// TestRegisterDoesNotUpdateMemoryWhenPersistenceFails checks transactional in-memory behavior.
func TestRegisterDoesNotUpdateMemoryWhenPersistenceFails(t *testing.T) {
	registry, err := Load(filepath.Join(t.TempDir(), "missing", "subscriptions.json"))
	if err != nil {
		t.Fatal(err)
	}

	err = registry.Register(&Subscription{ID: "billing", Pattern: ".*"})
	if err == nil {
		t.Fatal("Register() succeeded without a writable parent directory")
	}
	if got := len(registry.List()); got != 0 {
		t.Fatalf("List() length = %d, want 0 after failed persistence", got)
	}
}

// TestRegisterRejectsInvalidPattern verifies invalid expressions are not registered.
func TestRegisterRejectsInvalidPattern(t *testing.T) {
	registry := NewRegistry()
	err := registry.Register(&Subscription{ID: "invalid", Pattern: "["})
	if err == nil {
		t.Fatal("Register() accepted an invalid regular expression")
	}
}

// TestRemovePersistsAndRejectsUnknownIDs checks removal, persistence, and missing identifiers.
func TestRemovePersistsAndRejectsUnknownIDs(t *testing.T) {
	filePath := filepath.Join(t.TempDir(), "subscriptions.json")
	registry, err := Load(filePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(&Subscription{ID: "billing", Pattern: `^billing@example\.test$`}); err != nil {
		t.Fatal(err)
	}
	if err := registry.Remove("billing"); err != nil {
		t.Fatal(err)
	}
	if err := registry.Remove("billing"); !errors.Is(err, ErrSubscriptionIDNotFound) {
		t.Fatalf("Remove() error = %v, want %v", err, ErrSubscriptionIDNotFound)
	}
	loaded, err := Load(filePath)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(loaded.List()); got != 0 {
		t.Fatalf("loaded subscription count = %d, want 0", got)
	}
}
