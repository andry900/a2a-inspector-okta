// Copyright 2026 The A2A Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package server

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// oauthCallbackPath is where the identity provider (for example SAP IAS)
// sends the browser back with the authorization code. It has to be
// registered as a redirect URI of the OAuth client.
const oauthCallbackPath = "/oauth/callback"

const (
	oauthFlowTTL  = 10 * time.Minute
	oauthMaxFlows = 100
)

// oauthFlow is an authorization code login in progress. Its secrets stay in
// the backend; the UI gets only the token at the end.
type oauthFlow struct {
	sess         *session
	created      time.Time
	tokenURL     string
	clientID     string
	clientSecret string
	clientAuth   string
	redirectURI  string
	verifier     string

	done  bool
	token *oauthToken
	err   string
}

type oauthToken struct {
	AccessToken string `json:"accessToken,omitempty"`
	IDToken     string `json:"idToken,omitempty"`
	TokenType   string `json:"tokenType,omitempty"`
	ExpiresIn   int64  `json:"expiresIn,omitempty"`
}

type oauthFlows struct {
	mu    sync.Mutex
	flows map[string]*oauthFlow
}

func (f *oauthFlows) add(state string, flow *oauthFlow) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.flows == nil {
		f.flows = map[string]*oauthFlow{}
	}
	for k, v := range f.flows {
		if time.Since(v.created) > oauthFlowTTL {
			delete(f.flows, k)
		}
	}
	if len(f.flows) >= oauthMaxFlows {
		return false
	}
	f.flows[state] = flow
	return true
}

func (f *oauthFlows) get(state string) *oauthFlow {
	f.mu.Lock()
	defer f.mu.Unlock()
	flow := f.flows[state]
	if flow != nil && time.Since(flow.created) > oauthFlowTTL {
		delete(f.flows, state)
		return nil
	}
	return flow
}

type oauthStartRequest struct {
	AuthURL      string `json:"authUrl"`
	TokenURL     string `json:"tokenUrl"`
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"`
	Scope        string `json:"scope"`
	// ClientAuth is "basic" (the default) or "body".
	ClientAuth  string `json:"clientAuth"`
	RedirectURI string `json:"redirectUri"`
}

// httpsURL parses u, which has to be absolute and https, or http on loopback.
func httpsURL(name, u string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(u))
	if err != nil || parsed.Host == "" {
		return nil, fmt.Errorf("%s isn't a valid URL", name)
	}
	loopback := parsed.Hostname() == "localhost" || parsed.Hostname() == "127.0.0.1" || parsed.Hostname() == "::1"
	if parsed.Scheme != "https" && !(parsed.Scheme == "http" && loopback) {
		return nil, fmt.Errorf("%s must be an https URL", name)
	}
	return parsed, nil
}

// handleOAuthStart registers a login and returns the URL the browser opens.
func (s *Server) handleOAuthStart(w http.ResponseWriter, r *http.Request) {
	var req oauthStartRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid request.")
		return
	}
	authURL, err := httpsURL("Auth URL", req.AuthURL)
	if err == nil {
		_, err = httpsURL("Access Token URL", req.TokenURL)
	}
	redirect, rerr := url.Parse(req.RedirectURI)
	switch {
	case err != nil:
		writeError(w, http.StatusBadRequest, err.Error())
		return
	case req.ClientID == "":
		writeError(w, http.StatusBadRequest, "Client ID is required.")
		return
	case rerr != nil || redirect.Path != oauthCallbackPath || !strings.EqualFold(redirect.Host, r.Host):
		writeError(w, http.StatusBadRequest, "The callback URL has to be this inspector's "+oauthCallbackPath+".")
		return
	}
	clientAuth := req.ClientAuth
	if clientAuth != "body" {
		clientAuth = "basic"
	}

	state, verifier := randomString(24), randomString(48)
	challenge := sha256.Sum256([]byte(verifier))
	flow := &oauthFlow{
		sess:         sessionOf(r),
		created:      time.Now(),
		tokenURL:     strings.TrimSpace(req.TokenURL),
		clientID:     req.ClientID,
		clientSecret: req.ClientSecret,
		clientAuth:   clientAuth,
		redirectURI:  req.RedirectURI,
		verifier:     verifier,
	}
	if !s.oauth.add(state, flow) {
		writeError(w, http.StatusServiceUnavailable, "Too many logins in progress. Try again in a moment.")
		return
	}

	q := authURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", req.ClientID)
	q.Set("redirect_uri", req.RedirectURI)
	if req.Scope != "" {
		q.Set("scope", req.Scope)
	}
	q.Set("state", state)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
	q.Set("code_challenge_method", "S256")
	authURL.RawQuery = q.Encode()
	writeJSON(w, http.StatusOK, map[string]string{"state": state, "authUrl": authURL.String()})
}

// handleOAuthStatus tells the UI how its login is going. A finished login
// is handed over once.
func (s *Server) handleOAuthStatus(w http.ResponseWriter, r *http.Request) {
	state := r.PathValue("state")
	flow := s.oauth.get(state)
	if flow == nil || flow.sess != sessionOf(r) {
		writeError(w, http.StatusNotFound, "Unknown login.")
		return
	}
	s.oauth.mu.Lock()
	done, token, errMsg := flow.done, flow.token, flow.err
	if done {
		delete(s.oauth.flows, state)
	}
	s.oauth.mu.Unlock()
	switch {
	case !done:
		writeJSON(w, http.StatusOK, map[string]any{"status": "pending"})
	case errMsg != "":
		writeJSON(w, http.StatusOK, map[string]any{"status": "error", "error": errMsg})
	default:
		writeJSON(w, http.StatusOK, map[string]any{"status": "done", "token": token})
	}
}

// handleOAuthCallback receives the browser back from the identity provider
// and exchanges the code for a token. The unguessable state identifies the
// login; the session cookie isn't sent on this cross-site navigation.
func (s *Server) handleOAuthCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	state := q.Get("state")
	flow := s.oauth.get(state)
	if flow == nil {
		oauthPage(w, http.StatusBadRequest, "Login failed", "Unknown or expired login. Start it again from the inspector.")
		return
	}
	s.oauth.mu.Lock()
	finished := flow.done
	s.oauth.mu.Unlock()
	if finished {
		oauthPage(w, http.StatusBadRequest, "Login failed", "This login was already used.")
		return
	}

	var token *oauthToken
	var err error
	if e := q.Get("error"); e != "" {
		err = fmt.Errorf("%s: %s", e, q.Get("error_description"))
	} else if code := q.Get("code"); code == "" {
		err = fmt.Errorf("the identity provider sent no authorization code")
	} else {
		token, err = s.exchangeCode(r.Context(), flow, code)
	}

	s.oauth.mu.Lock()
	flow.done = true
	if err != nil {
		flow.err = err.Error()
	} else {
		flow.token = token
	}
	s.oauth.mu.Unlock()
	if err != nil {
		s.logf("oauth: %v", err)
		oauthPage(w, http.StatusBadGateway, "Login failed", err.Error())
		return
	}
	oauthPage(w, http.StatusOK, "Login completed", "You can close this window and go back to the inspector.")
}

func (s *Server) exchangeCode(ctx context.Context, flow *oauthFlow, code string) (*oauthToken, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {flow.redirectURI},
		"code_verifier": {flow.verifier},
	}
	if flow.clientAuth == "body" {
		form.Set("client_id", flow.clientID)
		form.Set("client_secret", flow.clientSecret)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, flow.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if flow.clientAuth != "body" {
		req.SetBasicAuth(flow.clientID, flow.clientSecret)
	}
	resp, err := s.oauthClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("token request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("token request failed: %w", err)
	}
	var out struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal(body, &out)
	switch {
	case resp.StatusCode != http.StatusOK:
		msg := strings.TrimSpace(out.Error + " " + out.Description)
		if msg == "" {
			msg = "status " + resp.Status
		}
		return nil, fmt.Errorf("the token endpoint refused the code: %s", msg)
	case out.AccessToken == "" && out.IDToken == "":
		return nil, fmt.Errorf("the token endpoint returned no token")
	}
	return &oauthToken{AccessToken: out.AccessToken, IDToken: out.IDToken, TokenType: out.TokenType, ExpiresIn: out.ExpiresIn}, nil
}

// oauthClient reaches token endpoints under the egress policy and trusted
// CAs, but not through the traffic recorder, which would keep the secrets.
func (s *Server) oauthClient() *http.Client {
	if s.opts.HTTPTransport != nil {
		return &http.Client{Transport: s.opts.HTTPTransport}
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	if s.opts.Egress != nil {
		t = s.opts.Egress.Transport()
	}
	if s.opts.RootCAs != nil {
		t.TLSClientConfig = &tls.Config{RootCAs: s.opts.RootCAs}
	}
	return &http.Client{Transport: t}
}

func oauthPage(w http.ResponseWriter, status int, title, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "<!doctype html><meta charset=utf-8><title>%[1]s</title>"+
		"<body style=\"font-family:sans-serif;margin:3em\"><h2>%[1]s</h2><p>%[2]s</p></body>",
		html.EscapeString(title), html.EscapeString(message))
}
