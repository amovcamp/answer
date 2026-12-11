/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package amovlab

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/apache/answer/plugin"
)

const flowTTL = 10 * time.Minute

type userCenter struct {
	website  *url.URL
	callback *url.URL
	clientID string
	secret   string
	client   *http.Client
}

type loginFlow struct {
	Verifier string
	ReturnTo string
}

func init() {
	website := os.Getenv("AMOVLAB_COMMUNITY_WEBSITE")
	callback := os.Getenv("AMOVLAB_COMMUNITY_CALLBACK")
	clientID := os.Getenv("AMOVLAB_COMMUNITY_CLIENT_ID")
	secret := os.Getenv("AMOVLAB_COMMUNITY_CLIENT_SECRET")
	if website == "" && callback == "" && clientID == "" && secret == "" {
		return
	}
	siteURL := trustedEndpoint(website)
	callbackURL := trustedEndpoint(callback)
	if (siteURL.Path != "" && siteURL.Path != "/") || clientID == "" || len(secret) < 32 ||
		callbackURL.Path != "/answer/api/v1/user-center/login/callback" {
		panic("invalid Amovlab user center configuration")
	}
	plugin.Register(&userCenter{
		website: siteURL, callback: callbackURL, clientID: clientID, secret: secret,
		client: &http.Client{
			Timeout:       5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	})
}

func trustedEndpoint(raw string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" ||
		u.ForceQuery || u.Fragment != "" ||
		(u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"))) {
		panic("invalid Amovlab user center endpoint")
	}
	return u
}

func (u *userCenter) Info() plugin.Info {
	label := plugin.Translator{Fn: func(*plugin.GinContext) string { return "阿木实验室" }}
	return plugin.Info{Name: label, SlugName: "amovlab-user-center", Description: label, Author: "Amovlab", Version: "1.0.0"}
}

func (u *userCenter) Description() plugin.UserCenterDesc {
	return plugin.UserCenterDesc{
		Name: "Amovlab", DisplayName: u.Info().Name, Url: u.website.String(),
		SignUpRedirectURL:         u.website.ResolveReference(&url.URL{Path: "/uc/signup"}).String(),
		EnabledOriginalUserSystem: true, PreferExternalLogin: true,
	}
}

func randomToken() string {
	var value [32]byte
	if _, err := rand.Read(value[:]); err != nil {
		panic("Amovlab login randomness unavailable")
	}
	return base64.RawURLEncoding.EncodeToString(value[:])
}

func validToken(value string) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(decoded) == 32
}

func (u *userCenter) flowCookie(state string) *http.Cookie {
	name := "amovlab-login-" + state
	secure := u.callback.Scheme == "https"
	if secure {
		name = "__Host-" + name
	}
	return &http.Cookie{
		Name: name, Path: "/", Secure: secure, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: int(flowTTL.Seconds()),
	}
}

func localReturnPath(raw string) string {
	target, err := url.Parse(raw)
	if err != nil || target.Host != "" || target.IsAbs() || len(raw) > 1500 ||
		!strings.HasPrefix(target.Path, "/") || strings.HasPrefix(target.Path, "//") ||
		strings.Contains(target.Path, "\\") || strings.IndexFunc(target.Path, unicode.IsControl) >= 0 {
		return "/questions"
	}
	for _, prefix := range []string{"/answer/", "/users/auth-landing", "/users/login", "/users/register"} {
		if strings.HasPrefix(target.Path, prefix) {
			return "/questions"
		}
	}
	return target.String()
}

// StartLogin implements the request-aware Answer user center login entry point.
func (u *userCenter) StartLogin(c *plugin.GinContext) string {
	return u.startAuthorization(c, "")
}

// StartSignUp starts website registration and reuses the normal login callback.
func (u *userCenter) StartSignUp(c *plugin.GinContext) string {
	return u.startAuthorization(c, "signup")
}

func (u *userCenter) startAuthorization(c *plugin.GinContext, prompt string) string {
	state, verifier := randomToken(), randomToken()
	returnTo := c.Query("return_to")
	if returnTo == "" {
		referrer, err := url.Parse(c.Request.Referer())
		if err == nil && referrer.Scheme == u.callback.Scheme && referrer.Host == u.callback.Host {
			returnTo = referrer.RequestURI()
		}
	}
	flow := loginFlow{Verifier: verifier, ReturnTo: localReturnPath(returnTo)}
	value, _ := json.Marshal(flow)
	cookie := u.flowCookie(state)
	cookie.Value = base64.RawURLEncoding.EncodeToString(value)
	http.SetCookie(c.Writer, cookie)
	proof := sha256.Sum256([]byte(verifier))
	destination := u.website.ResolveReference(&url.URL{Path: "/uc/community/authorize"})
	query := url.Values{
		"client_id": {u.clientID}, "redirect_uri": {u.callback.String()}, "response_type": {"code"},
		"state": {state}, "code_challenge_method": {"S256"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(proof[:])},
	}
	if prompt != "" {
		query.Set("prompt", prompt)
	}
	destination.RawQuery = query.Encode()
	return destination.String()
}

func (u *userCenter) LoginCallback(c *plugin.GinContext) (*plugin.UserCenterBasicUserInfo, error) {
	state, code := c.Query("state"), c.Query("code")
	cancelled := c.Query("error") == "access_denied" && code == ""
	if !validToken(state) || (!cancelled && !validToken(code)) {
		return nil, errors.New("Amovlab login response is invalid")
	}
	cookie := u.flowCookie(state)
	stored, err := c.Request.Cookie(cookie.Name)
	if err != nil {
		return nil, errors.New("Amovlab login has expired")
	}
	cookie.MaxAge = -1
	http.SetCookie(c.Writer, cookie)
	encoded, err := base64.RawURLEncoding.DecodeString(stored.Value)
	var flow loginFlow
	if err != nil || json.Unmarshal(encoded, &flow) != nil || !validToken(flow.Verifier) {
		return nil, errors.New("Amovlab login session is invalid")
	}
	if cancelled {
		c.Header("Cache-Control", "no-store")
		c.Header("Referrer-Policy", "no-referrer")
		c.Redirect(http.StatusFound, localReturnPath(flow.ReturnTo))
		c.Abort()
		return nil, nil
	}
	form := url.Values{
		"code": {code}, "grant_type": {"authorization_code"},
		"code_verifier": {flow.Verifier}, "redirect_uri": {u.callback.String()},
	}
	endpoint := u.website.ResolveReference(&url.URL{Path: "/uc/community/exchange"})
	request, err := http.NewRequestWithContext(c.Request.Context(), http.MethodPost, endpoint.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return nil, errors.New("could not start Amovlab identity request")
	}
	request.SetBasicAuth(u.clientID, u.secret)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := u.client.Do(request)
	if err != nil {
		return nil, errors.New("Amovlab identity provider is unavailable")
	}
	defer response.Body.Close()
	var identity struct {
		ID          string `json:"id"`
		DisplayName string `json:"display_name"`
	}
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 8192)).Decode(&identity) != nil {
		return nil, errors.New("Amovlab identity was rejected")
	}
	id, err := strconv.ParseUint(identity.ID, 10, 64)
	if err != nil || id == 0 || identity.ID != strconv.FormatUint(id, 10) {
		return nil, errors.New("Amovlab identity is invalid")
	}
	display := []rune(strings.TrimSpace(identity.DisplayName))
	if len(display) > 30 {
		display = display[:30]
	}
	if len(display) == 0 {
		display = []rune("Amovlab " + identity.ID)
	}
	c.Set("user_center_return_to", localReturnPath(flow.ReturnTo))
	return &plugin.UserCenterBasicUserInfo{
		ExternalID: identity.ID, Username: "amovlab-" + identity.ID,
		DisplayName: string(display), Status: plugin.UserStatusAvailable,
	}, nil
}

func (*userCenter) ControlCenterItems() []plugin.ControlCenter { return nil }
func (*userCenter) SignUpCallback(*plugin.GinContext) (*plugin.UserCenterBasicUserInfo, error) {
	return nil, errors.New("Amovlab signup is not enabled")
}
func (*userCenter) UserInfo(string) (*plugin.UserCenterBasicUserInfo, error)     { return nil, nil }
func (*userCenter) UserStatus(string) plugin.UserStatus                          { return plugin.UserStatusAvailable }
func (*userCenter) UserList([]string) ([]*plugin.UserCenterBasicUserInfo, error) { return nil, nil }
func (*userCenter) UserSettings(string) (*plugin.SettingInfo, error) {
	return &plugin.SettingInfo{}, nil
}
func (*userCenter) PersonalBranding(string) []*plugin.PersonalBranding { return nil }
func (*userCenter) AfterLogin(string, string)                          {}
