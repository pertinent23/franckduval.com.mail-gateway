package imapserver

import "github.com/emersion/go-imap/v2"

// searchOptionsPayload serializes result modifiers requested by an IMAP SEARCH.
type searchOptionsPayload struct {
	ReturnMin   bool `json:"return_min"`
	ReturnMax   bool `json:"return_max"`
	ReturnAll   bool `json:"return_all"`
	ReturnCount bool `json:"return_count"`
	ReturnSave  bool `json:"return_save"`
}

// marshalSearchOptions maps IMAP SEARCH result modifiers to backend JSON.
func marshalSearchOptions(options *imap.SearchOptions) searchOptionsPayload {
	return searchOptionsPayload{
		ReturnMin: options.ReturnMin, ReturnMax: options.ReturnMax,
		ReturnAll: options.ReturnAll, ReturnCount: options.ReturnCount,
		ReturnSave: options.ReturnSave,
	}
}
