package delivery

import (
	"bytes"
	"encoding/json"
	"errors"
)

// StringList decodes either a single JSON string or a JSON array of strings.
type StringList []string

// UnmarshalJSON accepts a single string value or an array of strings.
func (list *StringList) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*list = nil
		return nil
	}
	switch trimmed[0] {
	case '"':
		var single string
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return err
		}
		*list = StringList{single}
		return nil
	case '[':
		var values []string
		if err := json.Unmarshal(trimmed, &values); err != nil {
			return err
		}
		*list = StringList(values)
		return nil
	default:
		return errors.New("expected a JSON string or array of strings")
	}
}
