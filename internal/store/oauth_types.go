package store

import (
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
)

const (
	flowTTL         = 10 * time.Minute
	codeTTL         = 90 * time.Second
	refreshTTL      = 30 * 24 * time.Hour
	refreshMaxTTL   = 90 * 24 * time.Hour
	refreshGrace    = 180 * time.Second
	unusedClientTTL = 24 * time.Hour
)

type Client struct {
	ID, Name, AuthMethod          string
	SecretHash                    string `json:"-"`
	RedirectURIs, GrantTypes      []string
	Static                        bool
	CreatedAt                     time.Time
	FirstAuthorizedAt, LastUsedAt *time.Time
}

type Flow struct {
	ID, ClientID, RedirectURI, State, Challenge, Scope, Resource string
	BindingHash, Nonce, UserID, Email, ConsentHash               string
	OIDCProviderID                                               string
	OIDCProviderVersion, UserEpoch                               int64
	PasswordAttempts                                             int
	Phase                                                        FlowPhase
	Revision                                                     int64
}

type FlowPhase string

const (
	FlowLogin          FlowPhase = "login"
	FlowOIDCReserved   FlowPhase = "oidc_reserved"
	FlowOIDCRedirected FlowPhase = "oidc_redirected"
	FlowOIDCCallback   FlowPhase = "oidc_callback"
	FlowConsent        FlowPhase = "consent"
)

// Grant pairs the authorized claims with the revocation epoch read by the issuing transaction.
type Grant struct {
	// GrantID is shared by the tokens issued for one authorization.
	GrantID                                  string
	ClientID, UserID, Email, Scope, Resource string
	DeviceScope                              device.DeviceScope
	Epoch, UserEpoch                         int64
}

type ExchangeCodeRequest struct {
	CodeHash, ClientID, RedirectURI, CodeChallenge, Resource string
	GrantID, RefreshHash                                     string
	AccessTTL, RefreshTTL                                    time.Duration
}

// Rotation identifies the active refresh token after a rotation or retry.
type Rotation struct {
	Grant
	ActiveHash string
}
