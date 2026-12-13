package imapserver

import "github.com/emersion/go-imap/v2"

// statusOptionsPayload serializes the mailbox fields requested by an IMAP client.
type statusOptionsPayload struct {
	NumMessages    bool `json:"num_messages"`
	NumRecent      bool `json:"num_recent"`
	UIDNext        bool `json:"uid_next"`
	UIDValidity    bool `json:"uid_validity"`
	NumUnseen      bool `json:"num_unseen"`
	NumDeleted     bool `json:"num_deleted"`
	Size           bool `json:"size"`
	AppendLimit    bool `json:"append_limit"`
	DeletedStorage bool `json:"deleted_storage,omitempty"`
	HighestModSeq  bool `json:"highest_mod_seq"`
}

// marshalStatusOptions maps IMAP status option flags to backend JSON keys.
func marshalStatusOptions(options *imap.StatusOptions) statusOptionsPayload {
	if options == nil {
		return statusOptionsPayload{}
	}
	return statusOptionsPayload{
		NumMessages:    options.NumMessages,
		NumRecent:      options.NumRecent,
		UIDNext:        options.UIDNext,
		UIDValidity:    options.UIDValidity,
		NumUnseen:      options.NumUnseen,
		NumDeleted:     options.NumDeleted,
		Size:           options.Size,
		AppendLimit:    options.AppendLimit,
		DeletedStorage: options.DeletedStorage,
		HighestModSeq:  options.HighestModSeq,
	}
}
