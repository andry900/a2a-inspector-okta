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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestOAuthAuthorizationCode(t *testing.T) {
	var gotForm url.Values
	var user, pass string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotForm = r.PostForm
		user, pass, _ = r.BasicAuth()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "id_token": "it", "token_type": "Bearer", "expires_in": 3600})
	}))
	defer idp.Close()

	s := newServer(t, Options{})
	redirect := "http://" + testHost + oauthCallbackPath
	body, _ := json.Marshal(map[string]string{
		"authUrl": idp.URL + "/authorize", "tokenUrl": idp.URL + "/token",
		"clientId": "cid", "clientSecret": "sec", "scope": "openid", "redirectUri": redirect,
	})
	w := s.do(request{method: http.MethodPost, target: "/api/oauth:start", body: string(body), cookie: true})
	if w.Code != http.StatusOK {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	start := decodeBody[struct{ State, AuthURL string }](t, w)
	u, err := url.Parse(start.AuthURL)
	if err != nil || u.Query().Get("state") != start.State || u.Query().Get("code_challenge_method") != "S256" ||
		u.Query().Get("client_id") != "cid" || u.Query().Get("scope") != "openid" {
		t.Fatalf("auth URL %q", start.AuthURL)
	}

	pending := s.do(request{target: "/api/oauth/" + start.State, cookie: true})
	if !strings.Contains(pending.Body.String(), "pending") {
		t.Fatalf("status before callback: %s", pending.Body)
	}

	// The callback is a cross-site navigation: no session cookie.
	cb := s.do(request{target: oauthCallbackPath + "?code=abc&state=" + start.State})
	if cb.Code != http.StatusOK {
		t.Fatalf("callback: %d %s", cb.Code, cb.Body)
	}
	if user != "cid" || pass != "sec" || gotForm.Get("code") != "abc" || gotForm.Get("redirect_uri") != redirect || gotForm.Get("code_verifier") == "" {
		t.Fatalf("token request: user=%q form=%v", user, gotForm)
	}

	done := s.do(request{target: "/api/oauth/" + start.State, cookie: true})
	res := decodeBody[struct {
		Status string
		Token  struct{ AccessToken, IDToken string }
	}](t, done)
	if res.Status != "done" || res.Token.AccessToken != "at" || res.Token.IDToken != "it" {
		t.Fatalf("status: %s", done.Body)
	}
	if again := s.do(request{target: "/api/oauth/" + start.State, cookie: true}); again.Code != http.StatusNotFound {
		t.Fatalf("token handed over twice: %d", again.Code)
	}
}

func TestOAuthRejects(t *testing.T) {
	s := newServer(t, Options{})
	body := `{"authUrl":"https://idp.example/a","tokenUrl":"https://idp.example/t","clientId":"c","redirectUri":"http://evil.example/oauth/callback"}`
	if w := s.do(request{method: http.MethodPost, target: "/api/oauth:start", body: body, cookie: true}); w.Code != http.StatusBadRequest {
		t.Fatalf("foreign callback: %d", w.Code)
	}
	if w := s.do(request{target: oauthCallbackPath + "?code=x&state=nope"}); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown state: %d", w.Code)
	}
}
