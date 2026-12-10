package delivery

// Config contains the available OCI SMTP and HTTP transport settings.
type Config struct {
	SMTP SMTPConfig `json:"smtp"`
	HTTP OCIConfig  `json:"http"`
}
