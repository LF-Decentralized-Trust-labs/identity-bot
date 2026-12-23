package backup

import (
	"net/http"
	"time"
)

// PushRequest is the paired-device backup push protocol.
type PushRequest struct {
	ProtocolVersion int    `json:"protocol_version"`
	IdentityAID     string `json:"identity_aid,omitempty"`
	ArchiveB64      string `json:"archive_b64"`
	ArchiveSize     int    `json:"archive_size"`
	SentAt          string `json:"sent_at"`
}

// PushResponse is the receipt from a backup-only device.
type PushResponse struct {
	Received   bool   `json:"received"`
	StoredPath string `json:"stored_path,omitempty"`
	Message    string `json:"message,omitempty"`
}

// PairedPusher sends encrypted archives to paired agents.
type PairedPusher struct {
	Client *http.Client
}

func NewPairedPusher() *PairedPusher {
	return &PairedPusher{
		Client: &http.Client{Timeout: 120 * time.Second},
	}
}

func trimSlash(u string) string {
	for len(u) > 0 && u[len(u)-1] == '/' {
		u = u[:len(u)-1]
	}
	return u
}
