package observer

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
)

var ErrCredentialsRejected = errors.New("mailbox credentials rejected")

type MessageSummary struct {
	ID             string    `json:"id"`
	Mailbox        string    `json:"mailbox"`
	UIDValidity    uint32    `json:"uid_validity,omitempty"`
	UID            uint32    `json:"uid,omitempty"`
	From           []string  `json:"from,omitempty"`
	To             []string  `json:"to,omitempty"`
	Subject        string    `json:"subject,omitempty"`
	InternalDate   time.Time `json:"internal_date,omitempty"`
	Size           int64     `json:"size,omitempty"`
	Flags          []string  `json:"flags,omitempty"`
	HasAttachments bool      `json:"has_attachments"`
}

type MailboxEvent struct {
	EventID     string          `json:"event_id"`
	ObserverID  string          `json:"observer_id"`
	EventType   string          `json:"event_type"`
	InitialSync bool            `json:"initial_sync,omitempty"`
	Message     *MessageSummary `json:"message,omitempty"`
	Mailbox     string          `json:"mailbox,omitempty"`
	UID         uint32          `json:"uid,omitempty"`
	UIDValidity uint32          `json:"uid_validity,omitempty"`
	State       State           `json:"state,omitempty"`
	MessageText string          `json:"state_message,omitempty"`
	OccurredAt  time.Time       `json:"occurred_at"`
}

type OperationRequest struct {
	RequestID string `json:"request_id"`
	Operation string `json:"operation"`
	Mailbox   string `json:"mailbox,omitempty"`
	Cursor    string `json:"cursor,omitempty"`
	Limit     int    `json:"limit,omitempty"`
	MessageID string `json:"message_id,omitempty"`
}

type OperationResult struct {
	Count      int              `json:"count,omitempty"`
	Messages   []MessageSummary `json:"messages,omitempty"`
	Folders    []string         `json:"folders,omitempty"`
	NextCursor string           `json:"next_cursor,omitempty"`
	HasMore    bool             `json:"has_more,omitempty"`
	Content    []byte           `json:"content,omitempty"`
}

type Connector interface {
	Test(context.Context, Observer, Credentials) error
	Count(context.Context, Observer, Credentials, string) (int, error)
	Folders(context.Context, Observer, Credentials) ([]string, error)
	List(context.Context, Observer, Credentials, OperationRequest) (OperationResult, error)
	Fetch(context.Context, Observer, Credentials, string, string) ([]byte, error)
	Watch(
		context.Context,
		Observer,
		Credentials,
		func(MailboxEvent) error,
		func(string, FolderCursor) error,
		func(string) error,
	) error
}

type observerWorker struct {
	ctx    context.Context
	cancel context.CancelFunc
}

type Manager struct {
	registry  *Registry
	connector Connector
	callbacks *callbackClient

	mu      sync.Mutex
	started bool
	ctx     context.Context
	cancel  context.CancelFunc
	wake    chan struct{}
	workers map[string]observerWorker
}

func NewManager(registry *Registry, connector Connector, callbackTimeout time.Duration) (*Manager, error) {
	if registry == nil {
		return nil, errors.New("observer registry is required")
	}
	if connector == nil {
		return nil, errors.New("observer connector is required")
	}
	return &Manager{
		registry:  registry,
		connector: connector,
		callbacks: newCallbackClient(callbackTimeout),
		wake:      make(chan struct{}, 1),
		workers:   make(map[string]observerWorker),
	}, nil
}

func (manager *Manager) Start(ctx context.Context) {
	manager.mu.Lock()
	if manager.started {
		manager.mu.Unlock()
		return
	}
	manager.ctx, manager.cancel = context.WithCancel(ctx)
	manager.started = true
	manager.mu.Unlock()

	go manager.run()
}

func (manager *Manager) Close() {
	manager.mu.Lock()
	if manager.cancel != nil {
		manager.cancel()
	}
	for _, worker := range manager.workers {
		worker.cancel()
	}
	manager.workers = make(map[string]observerWorker)
	manager.mu.Unlock()
}

func (manager *Manager) Register(observer Observer) error {
	if err := manager.registry.Register(observer); err != nil {
		return err
	}
	manager.notifyService(observer.ID, "OBSERVER_STATE", map[string]any{
		"observer_id": observer.ID,
		"state":       StateWaitingCredentials,
	})
	return nil
}

func (manager *Manager) UpdateCredentials(ctx context.Context, id string, credentials Credentials) error {
	current, err := manager.registry.Get(id)
	if err != nil {
		return err
	}
	if err := credentials.Validate(); err != nil {
		return err
	}
	manager.mu.Lock()
	if worker, exists := manager.workers[id]; exists {
		worker.cancel()
		delete(manager.workers, id)
	}
	manager.mu.Unlock()
	if err := manager.registry.UpdateCredentials(id, credentials); err != nil {
		return err
	}
	if err := manager.connector.Test(ctx, current, credentials); err != nil {
		state := StateUnavailable
		if errors.Is(err, ErrCredentialsRejected) {
			state = StateCredentialsNeeded
		}
		if persistErr := manager.registry.SetState(id, state, safeError(err)); persistErr != nil {
			return fmt.Errorf("persist observer connection failure: %w", persistErr)
		}
		manager.notifyService(id, "OBSERVER_STATE", map[string]any{
			"observer_id": id,
			"state":       state,
			"message":     safeError(err),
		})
		return err
	}
	if err := manager.registry.SetState(id, StateActive, ""); err != nil {
		return err
	}
	manager.notifyService(id, "OBSERVER_STATE", map[string]any{
		"observer_id": id,
		"state":       StateActive,
	})
	manager.signal()
	return nil
}

func (manager *Manager) Submit(id string, request OperationRequest) error {
	observer, err := manager.registry.Get(id)
	if err != nil {
		return err
	}
	if observer.State != StateActive {
		return fmt.Errorf("observer is not active")
	}
	if strings.TrimSpace(request.RequestID) == "" {
		return errors.New("request_id is required")
	}
	switch request.Operation {
	case "count", "folders", "list", "fetch":
	default:
		return errors.New("operation must be count, folders, list, or fetch")
	}
	if (request.Operation == "list" || request.Operation == "fetch") && request.Mailbox == "" {
		return errors.New("mailbox is required for list and fetch")
	}
	if request.Operation == "fetch" && request.MessageID == "" {
		return errors.New("message_id is required for fetch")
	}
	if request.Operation == "list" && (request.Limit < 1 || request.Limit > 100) {
		return errors.New("list limit must be between 1 and 100")
	}

	manager.mu.Lock()
	ctx := manager.ctx
	started := manager.started
	manager.mu.Unlock()
	if !started || ctx == nil {
		return errors.New("observer manager is not running")
	}
	go manager.execute(ctx, observer, request)
	return nil
}

func (manager *Manager) Remove(id string) error {
	if err := manager.registry.Remove(id); err != nil {
		return err
	}
	manager.mu.Lock()
	if worker, exists := manager.workers[id]; exists {
		worker.cancel()
		delete(manager.workers, id)
	}
	manager.mu.Unlock()
	return nil
}

func (manager *Manager) Get(id string) (Observer, error) {
	return manager.registry.Get(id)
}

func (manager *Manager) List() []Observer {
	return manager.registry.List()
}

func (manager *Manager) run() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		manager.reconcile()
		select {
		case <-manager.ctx.Done():
			return
		case <-manager.wake:
		case <-ticker.C:
		}
	}
}

func (manager *Manager) reconcile() {
	observers := manager.registry.List()
	active := make(map[string]Observer)
	for _, current := range observers {
		if current.State == StateActive {
			active[current.ID] = current
		}
	}

	manager.mu.Lock()
	for id, worker := range manager.workers {
		if _, exists := active[id]; !exists {
			worker.cancel()
			delete(manager.workers, id)
		}
	}
	for id, current := range active {
		if _, exists := manager.workers[id]; exists {
			continue
		}
		ctx, cancel := context.WithCancel(manager.ctx)
		manager.workers[id] = observerWorker{ctx: ctx, cancel: cancel}
		go manager.watch(ctx, current)
	}
	manager.mu.Unlock()
}

func (manager *Manager) watch(ctx context.Context, current Observer) {
	defer func() {
		manager.mu.Lock()
		if worker, exists := manager.workers[current.ID]; exists && worker.ctx == ctx {
			delete(manager.workers, current.ID)
		}
		manager.mu.Unlock()
		manager.signal()
	}()
	for ctx.Err() == nil {
		if current.Cursors == nil {
			current.Cursors = make(map[string]FolderCursor)
		}
		credentials, err := manager.registry.Credentials(current.ID)
		if err != nil {
			log.Printf("load observer %s credentials: %v", current.ID, err)
			return
		}
		err = manager.connector.Watch(ctx, current, credentials, func(event MailboxEvent) error {
			if event.EventID == "" {
				return errors.New("mailbox event is missing event_id")
			}
			event.ObserverID = current.ID
			event.OccurredAt = time.Now().UTC()
			if err := manager.callbacks.postWithRetry(ctx, current.MailboxURL, event.EventType, event); err != nil {
				return err
			}
			if event.Mailbox != "" && event.UIDValidity > 0 {
				cursor := current.Cursors[event.Mailbox]
				if cursor.UIDValidity != event.UIDValidity {
					cursor = FolderCursor{UIDValidity: event.UIDValidity}
				}
				if event.UID > cursor.LastUID {
					cursor.LastUID = event.UID
				}
				if err := manager.registry.SetCursor(current.ID, event.Mailbox, cursor); err != nil {
					return err
				}
				current.Cursors[event.Mailbox] = cursor
			}
			return nil
		}, func(mailbox string, cursor FolderCursor) error {
			if err := manager.registry.SetCursor(current.ID, mailbox, cursor); err != nil {
				return err
			}
			current.Cursors[mailbox] = cloneCursor(cursor)
			return nil
		}, func(mailbox string) error {
			if err := manager.registry.DeleteCursor(current.ID, mailbox); err != nil {
				return err
			}
			delete(current.Cursors, mailbox)
			return nil
		})
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			state := StateUnavailable
			if errors.Is(err, ErrCredentialsRejected) {
				state = StateCredentialsNeeded
			}
			if persistErr := manager.registry.SetState(current.ID, state, safeError(err)); persistErr != nil {
				log.Printf("persist observer %s state: %v", current.ID, persistErr)
			}
			manager.notifyService(current.ID, "OBSERVER_STATE", map[string]any{
				"observer_id": current.ID,
				"state":       state,
				"message":     safeError(err),
			})
			return
		}
		if !waitContext(ctx, 5*time.Second) {
			return
		}
	}
}

func (manager *Manager) execute(ctx context.Context, current Observer, request OperationRequest) {
	credentials, err := manager.registry.Credentials(current.ID)
	var result OperationResult
	if err == nil {
		switch request.Operation {
		case "count":
			result.Count, err = manager.connector.Count(ctx, current, credentials, request.Mailbox)
		case "folders":
			result.Folders, err = manager.connector.Folders(ctx, current, credentials)
		case "list":
			result, err = manager.connector.List(ctx, current, credentials, request)
		case "fetch":
			result.Content, err = manager.connector.Fetch(ctx, current, credentials, request.Mailbox, request.MessageID)
		}
	}
	if errors.Is(err, ErrCredentialsRejected) {
		if stateErr := manager.registry.SetState(current.ID, StateCredentialsNeeded, safeError(err)); stateErr != nil {
			log.Printf("persist observer %s credential failure: %v", current.ID, stateErr)
		}
		manager.notifyService(current.ID, "OBSERVER_STATE", map[string]any{
			"observer_id": current.ID,
			"state":       StateCredentialsNeeded,
			"message":     safeError(err),
		})
	}
	data := map[string]any{
		"observer_id": current.ID,
		"request_id":  request.RequestID,
		"operation":   request.Operation,
		"success":     err == nil,
	}
	if err != nil {
		data["error"] = safeError(err)
	} else {
		data["result"] = result
	}
	if callbackErr := manager.callbacks.postWithRetry(ctx, current.MailboxURL, "REQUEST_RESULT", data); callbackErr != nil {
		log.Printf("deliver observer %s request %s result: %v", current.ID, request.RequestID, callbackErr)
	}
}

func (manager *Manager) notifyService(id, operation string, data any) {
	current, err := manager.registry.Get(id)
	if err != nil {
		return
	}
	manager.mu.Lock()
	ctx := manager.ctx
	manager.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	go func() {
		if err := manager.callbacks.postWithRetry(ctx, current.ServiceURL, operation, data); err != nil {
			log.Printf("notify observer %s service callback: %v", id, err)
		}
	}()
}

func (manager *Manager) signal() {
	select {
	case manager.wake <- struct{}{}:
	default:
	}
}

func waitContext(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func safeError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, ErrCredentialsRejected) {
		return "mailbox credentials rejected"
	}
	return err.Error()
}
