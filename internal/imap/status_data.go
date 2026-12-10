package imapserver

import "github.com/emersion/go-imap/v2"

// statusData contains the mailbox counters returned by a subscriber.
type statusData struct {
	NumMessages   *uint32  `json:"num_messages"`
	NumRecent     *uint32  `json:"num_recent"`
	UIDNext       imap.UID `json:"uid_next"`
	UIDValidity   uint32   `json:"uid_validity"`
	NumUnseen     *uint32  `json:"num_unseen"`
	NumDeleted    *uint32  `json:"num_deleted"`
	Size          *int64   `json:"size"`
	AppendLimit   *uint32  `json:"append_limit"`
	HighestModSeq uint64   `json:"highest_mod_seq"`
}

// toIMAP converts the subscriber's optional status values to the protocol model.
func (data *statusData) toIMAP() *imap.StatusData {
	if data == nil {
		return nil
	}
	return &imap.StatusData{
		NumMessages:   data.NumMessages,
		NumRecent:     data.NumRecent,
		UIDNext:       data.UIDNext,
		UIDValidity:   data.UIDValidity,
		NumUnseen:     data.NumUnseen,
		NumDeleted:    data.NumDeleted,
		Size:          data.Size,
		AppendLimit:   data.AppendLimit,
		HighestModSeq: data.HighestModSeq,
	}
}
