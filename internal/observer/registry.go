package observer

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

var (
	ErrNotFound = errors.New("observer not found")
	ErrExists   = errors.New("observer already exists")
)

type persistedObserver struct {
	Observer
	EncryptedCredentials string `json:"encrypted_credentials,omitempty"`
}

type Registry struct {
	mu        sync.RWMutex
	observers map[string]persistedObserver
	filePath  string
	key       []byte
}

func NewRegistry(filePath string, encryptionKey []byte) (*Registry, error) {
	if len(encryptionKey) != 0 && len(encryptionKey) != 32 {
		return nil, errors.New("observer credential encryption key must be 32 bytes")
	}
	registry := &Registry{
		observers: make(map[string]persistedObserver),
		filePath:  filePath,
		key:       append([]byte(nil), encryptionKey...),
	}
	if filePath == "" {
		return registry, nil
	}
	file, err := os.Open(filePath)
	if errors.Is(err, os.ErrNotExist) {
		return registry, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open observers file: %w", err)
	}
	defer file.Close()

	var stored []persistedObserver
	decoder := json.NewDecoder(file)
	if err := decoder.Decode(&stored); err != nil {
		if errors.Is(err, io.EOF) {
			return registry, nil
		}
		return nil, fmt.Errorf("decode observers file: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("decode observers file: unexpected trailing content")
	}
	for _, current := range stored {
		if err := current.Observer.Validate(); err != nil {
			return nil, fmt.Errorf("invalid observer in file: %w", err)
		}
		if _, exists := registry.observers[current.ID]; exists {
			return nil, fmt.Errorf("invalid observers file: %w", ErrExists)
		}
		if current.EncryptedCredentials != "" && len(registry.key) == 0 {
			return nil, errors.New("observer credentials exist but OBSERVER_CREDENTIALS_KEY is not configured")
		}
		registry.observers[current.ID] = current
	}
	return registry, nil
}

func (registry *Registry) Register(observer Observer) error {
	if err := observer.Validate(); err != nil {
		return err
	}
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if _, exists := registry.observers[observer.ID]; exists {
		return ErrExists
	}
	for _, current := range registry.observers {
		if normalizedEmail(current.Email) == normalizedEmail(observer.Email) {
			return ErrExists
		}
	}
	observer.State = StateWaitingCredentials
	observer.StateMessage = ""
	observer.UpdatedAt = time.Now().UTC()
	observer.Cursors = make(map[string]FolderCursor)
	updated := make(map[string]persistedObserver, len(registry.observers)+1)
	for id, current := range registry.observers {
		updated[id] = current
	}
	updated[observer.ID] = persistedObserver{Observer: cloneObserver(observer)}
	if err := registry.save(updated); err != nil {
		return err
	}
	registry.observers = updated
	return nil
}

func (registry *Registry) UpdateCredentials(id string, credentials Credentials) error {
	if err := credentials.Validate(); err != nil {
		return err
	}
	registry.mu.Lock()
	defer registry.mu.Unlock()
	current, exists := registry.observers[id]
	if !exists {
		return ErrNotFound
	}
	encrypted, err := registry.encrypt(credentials)
	if err != nil {
		return err
	}
	current.EncryptedCredentials = encrypted
	current.State = StateWaitingCredentials
	current.StateMessage = ""
	current.UpdatedAt = time.Now().UTC()
	updated := clonePersisted(registry.observers)
	updated[id] = current
	if err := registry.save(updated); err != nil {
		return err
	}
	registry.observers = updated
	return nil
}

func (registry *Registry) SetState(id string, state State, message string) error {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	current, exists := registry.observers[id]
	if !exists {
		return ErrNotFound
	}
	current.State = state
	current.StateMessage = message
	current.UpdatedAt = time.Now().UTC()
	updated := clonePersisted(registry.observers)
	updated[id] = current
	if err := registry.save(updated); err != nil {
		return err
	}
	registry.observers = updated
	return nil
}

func (registry *Registry) SetCursor(id, mailbox string, cursor FolderCursor) error {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	current, exists := registry.observers[id]
	if !exists {
		return ErrNotFound
	}
	if current.Cursors == nil {
		current.Cursors = make(map[string]FolderCursor)
	}
	current.Cursors[mailbox] = cloneCursor(cursor)
	current.UpdatedAt = time.Now().UTC()
	updated := clonePersisted(registry.observers)
	updated[id] = current
	if err := registry.save(updated); err != nil {
		return err
	}
	registry.observers = updated
	return nil
}

func (registry *Registry) DeleteCursor(id, mailbox string) error {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	current, exists := registry.observers[id]
	if !exists {
		return ErrNotFound
	}
	if _, exists := current.Cursors[mailbox]; !exists {
		return nil
	}
	delete(current.Cursors, mailbox)
	current.UpdatedAt = time.Now().UTC()
	updated := clonePersisted(registry.observers)
	updated[id] = current
	if err := registry.save(updated); err != nil {
		return err
	}
	registry.observers = updated
	return nil
}

func (registry *Registry) Credentials(id string) (Credentials, error) {
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	current, exists := registry.observers[id]
	if !exists {
		return Credentials{}, ErrNotFound
	}
	if current.EncryptedCredentials == "" {
		return Credentials{}, errors.New("observer credentials are not configured")
	}
	return registry.decrypt(current.EncryptedCredentials)
}

func (registry *Registry) Get(id string) (Observer, error) {
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	current, exists := registry.observers[id]
	if !exists {
		return Observer{}, ErrNotFound
	}
	return cloneObserver(current.Observer), nil
}

func (registry *Registry) List() []Observer {
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	observers := make([]Observer, 0, len(registry.observers))
	for _, current := range registry.observers {
		observers = append(observers, cloneObserver(current.Observer))
	}
	return observers
}

func (registry *Registry) Remove(id string) error {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if _, exists := registry.observers[id]; !exists {
		return ErrNotFound
	}
	updated := clonePersisted(registry.observers)
	delete(updated, id)
	if err := registry.save(updated); err != nil {
		return err
	}
	registry.observers = updated
	return nil
}

func (registry *Registry) encrypt(credentials Credentials) (string, error) {
	if len(registry.key) != 32 {
		return "", errors.New("OBSERVER_CREDENTIALS_KEY must be configured before credentials can be saved")
	}
	block, err := aes.NewCipher(registry.key)
	if err != nil {
		return "", fmt.Errorf("create observer credential cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("create observer credential encryption: %w", err)
	}
	plain, err := json.Marshal(credentials)
	if err != nil {
		return "", fmt.Errorf("encode observer credentials: %w", err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate observer credential nonce: %w", err)
	}
	sealed := aead.Seal(nonce, nonce, plain, nil)
	return base64.RawStdEncoding.EncodeToString(sealed), nil
}

func (registry *Registry) decrypt(encoded string) (Credentials, error) {
	if len(registry.key) != 32 {
		return Credentials{}, errors.New("OBSERVER_CREDENTIALS_KEY must be configured to read observer credentials")
	}
	sealed, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return Credentials{}, fmt.Errorf("decode encrypted observer credentials: %w", err)
	}
	block, err := aes.NewCipher(registry.key)
	if err != nil {
		return Credentials{}, fmt.Errorf("create observer credential cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return Credentials{}, fmt.Errorf("create observer credential encryption: %w", err)
	}
	if len(sealed) < aead.NonceSize() {
		return Credentials{}, errors.New("encrypted observer credentials are truncated")
	}
	nonce, ciphertext := sealed[:aead.NonceSize()], sealed[aead.NonceSize():]
	plain, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return Credentials{}, fmt.Errorf("decrypt observer credentials: %w", err)
	}
	var credentials Credentials
	if err := json.Unmarshal(plain, &credentials); err != nil {
		return Credentials{}, fmt.Errorf("decode observer credentials: %w", err)
	}
	return credentials, nil
}

func (registry *Registry) save(observers map[string]persistedObserver) error {
	if registry.filePath == "" {
		return nil
	}
	list := make([]persistedObserver, 0, len(observers))
	for _, current := range observers {
		list = append(list, current)
	}
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return fmt.Errorf("encode observers: %w", err)
	}
	file, err := os.CreateTemp(filepath.Dir(registry.filePath), ".observers-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary observers file: %w", err)
	}
	tempPath := file.Name()
	defer os.Remove(tempPath)
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return fmt.Errorf("set observers file permissions: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return fmt.Errorf("write observers file: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync observers file: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close observers file: %w", err)
	}
	if err := os.Rename(tempPath, registry.filePath); err != nil {
		return fmt.Errorf("replace observers file: %w", err)
	}
	return nil
}

func clonePersisted(source map[string]persistedObserver) map[string]persistedObserver {
	clone := make(map[string]persistedObserver, len(source))
	for id, current := range source {
		current.Observer = cloneObserver(current.Observer)
		clone[id] = current
	}
	return clone
}

func cloneCursor(cursor FolderCursor) FolderCursor {
	cursor.UIDLs = append([]string(nil), cursor.UIDLs...)
	return cursor
}
