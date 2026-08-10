package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lizhicheng00/mgmt-service/internal/domain"
	"github.com/lizhicheng00/mgmt-service/internal/service"
)

type fakeApplication struct {
	exchangeResult domain.LoginResult
	authIdentity   domain.Identity
	authError      error
}

func (f *fakeApplication) ExchangeIAM(
	context.Context, domain.IAMIdentity, string, string,
) (domain.LoginResult, error) {
	return f.exchangeResult, nil
}
func (f *fakeApplication) Authenticate(context.Context, string) (domain.Identity, error) {
	return f.authIdentity, f.authError
}
func (f *fakeApplication) ListAPIKeys(context.Context, domain.Identity) ([]domain.APIKey, error) {
	return []domain.APIKey{}, nil
}
func (f *fakeApplication) CreateAPIKey(
	context.Context, domain.Identity, string, string,
) (domain.IssuedAPIKey, error) {
	return domain.IssuedAPIKey{}, nil
}
func (f *fakeApplication) RotateAPIKey(
	context.Context, domain.Identity, string,
) (domain.IssuedAPIKey, error) {
	return domain.IssuedAPIKey{}, nil
}
func (f *fakeApplication) RevokeAPIKey(context.Context, domain.Identity, string) error {
	return nil
}

type readyStore struct{ err error }

func (s readyStore) Ping(context.Context) error { return s.err }

func TestExchangeRejectsUntrustedIdentityHeaders(t *testing.T) {
	server := newTestServer(&fakeApplication{})
	request := httptest.NewRequest(http.MethodPost, "/v1/auth/iam/exchange",
		strings.NewReader(`{"clientId":"workstation-1"}`))
	request.Header.Set("X-IAM-Domain-Id", "domain-1")
	request.Header.Set("X-IAM-User-Id", "user-1")
	response := httptest.NewRecorder()

	server.ServeHTTP(response, request)

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body)
	}
	assertErrorCode(t, response, "UNAUTHORIZED")
}

func TestExchangeReturnsCredentialWithoutCaching(t *testing.T) {
	application := &fakeApplication{exchangeResult: domain.LoginResult{
		Identity: domain.Identity{
			AccountNamespace: "ns-account",
			PrincipalID:      "prn-test",
			Namespace:        "ns-user",
		},
		APIKey: domain.IssuedAPIKey{
			APIKey: domain.APIKey{
				ID: "key-id", ClientID: "workstation-1", Name: "cli",
				Prefix: "dbk_key-id_", Status: "active",
				ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now(),
			},
			Value: "dbk_key-id_secret",
		},
	}}
	server := newTestServer(application)
	request := httptest.NewRequest(http.MethodPost, "/v1/auth/iam/exchange",
		strings.NewReader(`{"clientId":"workstation-1"}`))
	request.Header.Set("X-DevBridge-Proxy-Token", strings.Repeat("t", 32))
	request.Header.Set("X-IAM-Domain-Id", "domain-1")
	request.Header.Set("X-IAM-User-Id", "user-1")
	response := httptest.NewRecorder()

	server.ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body)
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", response.Header().Get("Cache-Control"))
	}
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body["namespace"] != "ns-user" || body["apiKey"] == nil {
		t.Fatalf("response = %#v", body)
	}
}

func TestAuthenticatedEndpointUsesAPIKeyMiddleware(t *testing.T) {
	application := &fakeApplication{authError: &service.Error{
		Kind:    service.KindUnauthorized,
		Code:    "UNAUTHORIZED",
		Message: "authentication failed",
		Target:  "X-API-Key",
	}}
	server := newTestServer(application)
	request := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
	response := httptest.NewRecorder()

	server.ServeHTTP(response, request)

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body)
	}
	assertErrorCode(t, response, "UNAUTHORIZED")
}

func TestReadyReportsDatabaseFailure(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server := NewServer(&fakeApplication{}, readyStore{err: errors.New("down")},
		strings.Repeat("t", 32), logger)
	request := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	response := httptest.NewRecorder()

	server.ServeHTTP(response, request)

	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body)
	}
	assertErrorCode(t, response, "NOT_READY")
}

func newTestServer(application Application) *Server {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return NewServer(application, readyStore{}, strings.Repeat("t", 32), logger)
}

func assertErrorCode(t *testing.T, response *httptest.ResponseRecorder, expected string) {
	t.Helper()
	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode error response: %v", err)
	}
	if body.Error.Code != expected {
		t.Fatalf("error code = %q, want %q", body.Error.Code, expected)
	}
}
