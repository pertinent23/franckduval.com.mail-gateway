package imapserver

import (
	"time"

	"github.com/emersion/go-imap/v2"
)

// searchCriteriaPayload serializes nested IMAP search criteria for the subscriber.
// Pointer timestamps ensure unset dates are omitted rather than marshaled as 0001-01-01T00:00:00Z.
type searchCriteriaPayload struct {
	SeqNum     []string                   `json:"seq_num,omitempty"`
	UID        []string                   `json:"uid,omitempty"`
	Since      *time.Time                 `json:"since,omitempty"`
	Before     *time.Time                 `json:"before,omitempty"`
	SentSince  *time.Time                 `json:"sent_since,omitempty"`
	SentBefore *time.Time                 `json:"sent_before,omitempty"`
	Header     []headerSearchPayload      `json:"header,omitempty"`
	Body       []string                   `json:"body,omitempty"`
	Text       []string                   `json:"text,omitempty"`
	Flag       []imap.Flag                `json:"flag,omitempty"`
	NotFlag    []imap.Flag                `json:"not_flag,omitempty"`
	Larger     int64                      `json:"larger,omitempty"`
	Smaller    int64                      `json:"smaller,omitempty"`
	Not        []searchCriteriaPayload    `json:"not,omitempty"`
	Or         [][2]searchCriteriaPayload `json:"or,omitempty"`
}

// marshalSearchCriteria serializes number sets, headers, and recursively nested conditions.
func marshalSearchCriteria(criteria *imap.SearchCriteria) searchCriteriaPayload {
	if criteria == nil {
		return searchCriteriaPayload{}
	}
	payload := searchCriteriaPayload{
		Since:      optionalTime(criteria.Since),
		Before:     optionalTime(criteria.Before),
		SentSince:  optionalTime(criteria.SentSince),
		SentBefore: optionalTime(criteria.SentBefore),
		Body:       criteria.Body,
		Text:       criteria.Text,
		Flag:       criteria.Flag,
		NotFlag:    criteria.NotFlag,
		Larger:     criteria.Larger,
		Smaller:    criteria.Smaller,
	}
	for _, set := range criteria.SeqNum {
		payload.SeqNum = append(payload.SeqNum, set.String())
	}
	for _, set := range criteria.UID {
		payload.UID = append(payload.UID, set.String())
	}
	for _, field := range criteria.Header {
		payload.Header = append(payload.Header, headerSearchPayload{Key: field.Key, Value: field.Value})
	}
	for index := range criteria.Not {
		payload.Not = append(payload.Not, marshalSearchCriteria(&criteria.Not[index]))
	}
	for _, pair := range criteria.Or {
		payload.Or = append(payload.Or, [2]searchCriteriaPayload{
			marshalSearchCriteria(&pair[0]),
			marshalSearchCriteria(&pair[1]),
		})
	}
	return payload
}

// optionalTime returns nil when value is the zero time so JSON omitempty omits it.
func optionalTime(value time.Time) *time.Time {
	if value.IsZero() {
		return nil
	}
	copied := value.UTC()
	return &copied
}
