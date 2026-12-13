package imapserver

import "github.com/emersion/go-imap/v2"

// statusData contains the mailbox counters returned by a subscriber.
type statusData struct {
	NumMessages    *uint32  `json:"num_messages"`
	NumRecent      *uint32  `json:"num_recent"`
	UIDNext        imap.UID `json:"uid_next"`
	UIDValidity    uint32   `json:"uid_validity"`
	NumUnseen      *uint32  `json:"num_unseen"`
	NumDeleted     *uint32  `json:"num_deleted"`
	Size           *int64   `json:"size"`
	AppendLimit    *uint32  `json:"append_limit"`
	DeletedStorage *int64   `json:"deleted_storage"`
	HighestModSeq  uint64   `json:"highest_mod_seq"`
}

// toIMAP converts subscriber status values to a nil-safe go-imap StatusData model.
// go-imap/v2's writeStatus unconditionally dereferences every pointer field requested
// by the client (NumMessages, NumRecent, NumUnseen, NumDeleted, Size, DeletedStorage),
// so omitted counters default to 0 and zero UID metadata defaults to 1.
func (data *statusData) toIMAP(mailbox string) *imap.StatusData {
	if data == nil {
		return nil
	}
	uidNext := data.UIDNext
	if uidNext == 0 {
		uidNext = 1
	}
	uidValidity := data.UIDValidity
	if uidValidity == 0 {
		uidValidity = 1
	}
	appendLimit := data.AppendLimit
	if appendLimit == nil {
		limit := uint32(appendMaxBytes)
		appendLimit = &limit
	}
	return &imap.StatusData{
		Mailbox:        mailbox,
		NumMessages:    nonNilUint32(data.NumMessages),
		NumRecent:      nonNilUint32(data.NumRecent),
		UIDNext:        uidNext,
		UIDValidity:    uidValidity,
		NumUnseen:      nonNilUint32(data.NumUnseen),
		NumDeleted:     nonNilUint32(data.NumDeleted),
		Size:           nonNegativeInt64(data.Size),
		AppendLimit:    appendLimit,
		DeletedStorage: nonNegativeInt64(data.DeletedStorage),
		HighestModSeq:  data.HighestModSeq,
	}
}

// nonNilUint32 returns a copy of value, or a pointer to 0 when omitted by the subscriber.
func nonNilUint32(value *uint32) *uint32 {
	var resolved uint32
	if value != nil {
		resolved = *value
	}
	return &resolved
}

// nonNegativeInt64 returns a non-negative copy of value, or a pointer to 0 when omitted.
func nonNegativeInt64(value *int64) *int64 {
	var resolved int64
	if value != nil && *value > 0 {
		resolved = *value
	}
	return &resolved
}
