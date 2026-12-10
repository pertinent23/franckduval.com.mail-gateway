package backend

import "encoding/json"

// operationResponse contains a mailbox operation result or application error.
type operationResponse struct {
	OK    *bool           `json:"ok"`
	Error string          `json:"error"`
	Data  json.RawMessage `json:"data"`
}
