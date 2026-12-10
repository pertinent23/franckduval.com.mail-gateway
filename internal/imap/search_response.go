package imapserver

// searchResponse contains the identifiers and aggregate search results.
type searchResponse struct {
	Numbers []uint32 `json:"numbers"`
	Min     uint32   `json:"min"`
	Max     uint32   `json:"max"`
	Count   uint32   `json:"count"`
	ModSeq  uint64   `json:"mod_seq"`
}
