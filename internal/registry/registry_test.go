package registry

import (
	"errors"
	"fmt"
	"os"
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

// TestMatchNormalizesEmailDomainCaseInsensitively checks RFC 5321 domain case-insensitivity.
func TestMatchNormalizesEmailDomainCaseInsensitively(t *testing.T) {
	registry := NewRegistry()
	if err := registry.Register(&Subscription{
		ID:      "domain",
		Pattern: `^[a-z]+@example\.com$`,
	}); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(&Subscription{
		ID:      "idn",
		Pattern: `^[^@]+@bücher\.example$`,
	}); err != nil {
		t.Fatal(err)
	}

	match, err := registry.Match("Alice@EXAMPLE.COM")
	if err != nil || match.ID != "domain" {
		t.Fatalf("Match(Alice@EXAMPLE.COM) = (%#v, %v), want domain", match, err)
	}
	idnMatch, err := registry.Match("reader@BÜCHER.EXAMPLE")
	if err != nil || idnMatch.ID != "idn" {
		t.Fatalf("Match(reader@BÜCHER.EXAMPLE) = (%#v, %v), want idn", idnMatch, err)
	}
}

// TestLoadHandlesEmptyFileAndRejectsTrailingData checks startup resilience on empty JSON files.
func TestLoadHandlesEmptyFileAndRejectsTrailingData(t *testing.T) {
	emptyPath := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(emptyPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(emptyPath)
	if err != nil || len(loaded.List()) != 0 {
		t.Fatalf("Load(empty) = (%#v, %v), want empty registry", loaded, err)
	}

	trailingPath := filepath.Join(t.TempDir(), "trailing.json")
	if err := os.WriteFile(trailingPath, []byte("[] trailing"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(trailingPath); err == nil {
		t.Fatal("Load() accepted trailing non-JSON content")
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

// TestUpdateReplacesSubscriptionInPlaceAndPersists checks replacement and matching order.
func TestUpdateReplacesSubscriptionInPlaceAndPersists(t *testing.T) {
	filePath := filepath.Join(t.TempDir(), "subscriptions.json")
	registry, err := Load(filePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(&Subscription{
		ID:      "billing",
		Pattern: `^billing@example\.test$`,
	}); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(&Subscription{
		ID:      "support",
		Pattern: `^support@example\.test$`,
	}); err != nil {
		t.Fatal(err)
	}

	if err := registry.Update(&Subscription{
		ID:          "billing",
		Pattern:     `^new-billing@example\.test$`,
		OutboundURL: "https://billing.example.test/outbound",
	}); err != nil {
		t.Fatal(err)
	}
	match, err := registry.Match("new-billing@example.test")
	if err != nil || match.ID != "billing" || match.OutboundURL == "" {
		t.Fatalf("updated Match() = (%#v, %v)", match, err)
	}
	if _, err := registry.Match("billing@example.test"); !errors.Is(err, ErrSubscriptionNotFound) {
		t.Fatalf("old pattern Match() error = %v, want %v", err, ErrSubscriptionNotFound)
	}
	if list := registry.List(); len(list) != 2 || list[0].ID != "billing" || list[1].ID != "support" {
		t.Fatalf("Update() changed subscription order: %#v", list)
	}

	loaded, err := Load(filePath)
	if err != nil {
		t.Fatal(err)
	}
	persisted, err := loaded.Match("new-billing@example.test")
	if err != nil || persisted.OutboundURL != "https://billing.example.test/outbound" {
		t.Fatalf("persisted updated subscription = (%#v, %v)", persisted, err)
	}
}

// TestUpdateLeavesRegistryUnchangedOnFailure checks missing IDs and persistence errors.
func TestUpdateLeavesRegistryUnchangedOnFailure(t *testing.T) {
	registry := NewRegistry()
	original := &Subscription{ID: "billing", Pattern: `^billing@example\.test$`}
	if err := registry.Register(original); err != nil {
		t.Fatal(err)
	}
	if err := registry.Update(&Subscription{ID: "missing", Pattern: ".*"}); !errors.Is(err, ErrSubscriptionIDNotFound) {
		t.Fatalf("Update(missing) error = %v, want %v", err, ErrSubscriptionIDNotFound)
	}

	registry.filePath = filepath.Join(t.TempDir(), "missing", "subscriptions.json")
	err := registry.Update(&Subscription{ID: "billing", Pattern: `^new@example\.test$`})
	if err == nil {
		t.Fatal("Update() succeeded without a writable parent directory")
	}
	match, matchErr := registry.Match("billing@example.test")
	if matchErr != nil || match.ID != "billing" {
		t.Fatalf("registry changed after failed persistence: (%#v, %v)", match, matchErr)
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

// TestEmailDomainFromPattern checks literal email domain extraction and validation.
func TestEmailDomainFromPattern(t *testing.T) {
	tests := []struct {
		pattern string
		want    string
		wantErr bool
	}{
		{pattern: `^[^@]+@example\.com$`, want: "example.com"},
		{pattern: `(?i)^[^@]+@example\.com$`, want: "example.com"},
		{pattern: `(?i)^[^@]+@franckduval\.com$`, want: "franckduval.com"},
		{pattern: `(?i)^.+@bücher\.example$`, want: "xn--bcher-kva.example"},
		{pattern: `^billing@example\.com$`, want: "example.com"},
		{pattern: `^.+@bücher\.example$`, want: "xn--bcher-kva.example"},
		{pattern: `^[^@]+@localhost$`, wantErr: true},
		{pattern: `.*@example\.com`, wantErr: true},
		{pattern: `^.*@.*$`, wantErr: true},
		{pattern: `^.*@example\.com$|^.*@other\.com$`, wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.pattern, func(t *testing.T) {
			got, err := EmailDomainFromPattern(test.pattern)
			if test.wantErr {
				if err == nil {
					t.Fatalf("EmailDomainFromPattern(%q) succeeded, want error", test.pattern)
				}
				return
			}
			if err != nil {
				t.Fatalf("EmailDomainFromPattern(%q): %v", test.pattern, err)
			}
			if got != test.want {
				t.Fatalf("EmailDomainFromPattern(%q) = %q, want %q", test.pattern, got, test.want)
			}
		})
	}
}
