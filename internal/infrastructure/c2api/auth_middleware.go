// Package c2api implementa a API REST modular do Plano de Controle (C2)
// seguindo o contrato OpenAPI em specs/001-endpoint-dlp-swg/contracts/c2-api.yaml.
package c2api

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"
)

type authRole uint8

const (
	roleNone authRole = iota
	roleAgent
	roleAdmin
)

// AuthConfig armazena os tokens Bearer segregados por função (Agente vs SOC Admin).
type AuthConfig struct {
	AgentToken string
	AdminToken string
}

func (a AuthConfig) authenticate(r *http.Request) authRole {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if authHeader == "" {
		return roleNone
	}
	const prefix = "Bearer "
	if len(authHeader) <= len(prefix) || !strings.EqualFold(authHeader[:len(prefix)], prefix) {
		return roleNone
	}
	token := strings.TrimSpace(authHeader[len(prefix):])
	if token == "" {
		return roleNone
	}

	// Comparação em tempo constante previne timing side-channel attacks nos tokens Bearer.
	if a.AdminToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(a.AdminToken)) == 1 {
		return roleAdmin
	}
	if a.AgentToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(a.AgentToken)) == 1 {
		return roleAgent
	}
	return roleNone
}

// RequireAgent exige token de agente (retorna 401 se ausente/inválido, 403 se admin sem escopo de agente).
func (a AuthConfig) RequireAgent(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch a.authenticate(r) {
		case roleAgent:
			next(w, r)
		case roleAdmin:
			writeError(w, http.StatusForbidden, "admin token cannot impersonate endpoint agent")
		default:
			writeError(w, http.StatusUnauthorized, "missing or invalid bearer token")
		}
	}
}

// RequireAdmin exige token administrativo do SOC (retorna 403 se for token de agente).
func (a AuthConfig) RequireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch a.authenticate(r) {
		case roleAdmin:
			next(w, r)
		case roleAgent:
			writeError(w, http.StatusForbidden, "agent token is not authorized for administrative operation")
		default:
			writeError(w, http.StatusUnauthorized, "missing or invalid bearer token")
		}
	}
}

// RequireAgentOrAdmin aceita tanto agentes quanto administradores (ex.: GET /api/v1/policy).
func (a AuthConfig) RequireAgentOrAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.authenticate(r) == roleNone {
			writeError(w, http.StatusUnauthorized, "missing or invalid bearer token")
			return
		}
		next(w, r)
	}
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
