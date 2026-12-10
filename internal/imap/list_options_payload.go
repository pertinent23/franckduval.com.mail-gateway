package imapserver

import "github.com/emersion/go-imap/v2"

// listOptionsPayload serializes mailbox selection and response options.
type listOptionsPayload struct {
	SelectSubscribed     bool                  `json:"select_subscribed"`
	SelectRemote         bool                  `json:"select_remote"`
	SelectRecursiveMatch bool                  `json:"select_recursive_match"`
	SelectSpecialUse     bool                  `json:"select_special_use"`
	ReturnSubscribed     bool                  `json:"return_subscribed"`
	ReturnChildren       bool                  `json:"return_children"`
	ReturnStatus         *statusOptionsPayload `json:"return_status,omitempty"`
	ReturnSpecialUse     bool                  `json:"return_special_use"`
}

// marshalListOptions converts library options and any nested STATUS request to JSON form.
func marshalListOptions(options *imap.ListOptions) listOptionsPayload {
	var status *statusOptionsPayload
	if options.ReturnStatus != nil {
		value := marshalStatusOptions(options.ReturnStatus)
		status = &value
	}
	return listOptionsPayload{
		SelectSubscribed: options.SelectSubscribed, SelectRemote: options.SelectRemote,
		SelectRecursiveMatch: options.SelectRecursiveMatch, SelectSpecialUse: options.SelectSpecialUse,
		ReturnSubscribed: options.ReturnSubscribed, ReturnChildren: options.ReturnChildren,
		ReturnStatus: status, ReturnSpecialUse: options.ReturnSpecialUse,
	}
}
