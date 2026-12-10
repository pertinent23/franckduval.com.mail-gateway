package delivery

// SMTPConfig contains the OCI Email Delivery SMTP endpoint and credentials.
type SMTPConfig struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
}
