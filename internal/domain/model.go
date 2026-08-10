package domain

import "time"

type IAMIdentity struct {
	DomainID string
	UserID   string
	UserName string
}

type IdentitySeed struct {
	AccountID        string
	AccountNamespace string
	PrincipalID      string
	NamespaceID      string
	Namespace        string
	Source           string
}

type Identity struct {
	AccountID        string `json:"-"`
	AccountNamespace string `json:"accountNamespace"`
	PrincipalID      string `json:"principalId"`
	NamespaceID      string `json:"-"`
	Namespace        string `json:"namespace"`
	IAMDomainID      string `json:"-"`
	IAMUserID        string `json:"-"`
	IAMUserName      string `json:"iamUserName,omitempty"`
}

type NewAPIKey struct {
	ID          string
	NamespaceID string
	PrincipalID string
	ClientID    string
	Name        string
	Prefix      string
	SecretHash  []byte
	ExpiresAt   time.Time
}

type APIKey struct {
	ID         string     `json:"id"`
	ClientID   string     `json:"clientId"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	Status     string     `json:"status"`
	ExpiresAt  time.Time  `json:"expiresAt"`
	LastUsedAt *time.Time `json:"lastUsedAt,omitempty"`
	CreatedAt  time.Time  `json:"createdAt"`
	RevokedAt  *time.Time `json:"revokedAt,omitempty"`
}

type IssuedAPIKey struct {
	APIKey
	Value string `json:"value"`
}

type LoginResult struct {
	Identity
	APIKey IssuedAPIKey `json:"apiKey"`
}

type Credential struct {
	Identity
	APIKeyID   string
	Status     string
	SecretHash []byte
	ExpiresAt  time.Time
}
