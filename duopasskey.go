package duopasskey

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const browserFeatures = `{"touch_supported":false,"platform_authenticator_status":"available","webauthn_supported":true,"screen_resolution_height":1080,"screen_resolution_width":1920,"screen_color_depth":24,"is_uvpa_available":true,"client_capabilities_uvpa":true}`

type session struct {
	http    *http.Client
	apiHost string
	sid     string
	authkey string
	rtg     string
}

// Authenticate returns the URL Duo redirects to.
func Authenticate(ctx context.Context, client *http.Client, prompt *url.URL, keyPEM []byte) (string, error) {
	seg := strings.Split(prompt.Path, "/")
	if !strings.HasSuffix(prompt.Host, ".duosecurity.com") || len(seg) < 3 || seg[1] != "prompt" {
		return "", fmt.Errorf("unexpected Duo prompt URL: %s", prompt)
	}

	s := &session{
		http:    client,
		apiHost: prompt.Host,
		sid:     seg[2],
		authkey: prompt.Query().Get("authkey"),
		rtg:     prompt.Query().Get("req_trace_group"),
	}

	if s.authkey == "" {
		return "", fmt.Errorf("missing authkey in Duo prompt URL %s", prompt)
	}

	return s.authenticate(ctx, keyPEM)
}

func (c *session) authenticate(ctx context.Context, keyPEM []byte) (string, error) {
	if err := c.preAuth(ctx); err != nil {
		return "", err
	}

	sessionID, challenge, rpID, credID, err := c.passkeyChallenge(ctx)
	if err != nil {
		return "", err
	}

	a, err := sign(rpID, "https://"+c.apiHost, challenge, keyPEM)
	if err != nil {
		return "", fmt.Errorf("sign assertion: %w", err)
	}

	if err := c.submitAssertion(ctx, sessionID, credID, a); err != nil {
		return "", err
	}

	return c.finalize(ctx)
}

func (c *session) preAuth(ctx context.Context) error {
	ak, bf := url.QueryEscape(c.authkey), url.QueryEscape(browserFeatures)

	if _, err := c.get(ctx, "/auth/payload?authkey="+ak+"&browser_features="+bf); err != nil {
		return fmt.Errorf("payload: %w", err)
	}

	raw, err := c.get(ctx, "/pre_authn/evaluation?authkey="+ak+"&browser_features="+bf+"&local_trust_choice=undecided")
	if err != nil {
		return fmt.Errorf("pre_authn eval: %w", err)
	}

	var ev struct {
		AuthFactorsContext struct {
			AvailableUnifiedAuthFactors struct {
				Factors []struct {
					FactorType string `json:"factor_type"`
				} `json:"factors"`
			} `json:"available_unified_auth_factors"`
		} `json:"auth_factors_context"`
	}
	if err := json.Unmarshal(raw, &ev); err != nil {
		return fmt.Errorf("pre_authn eval decode: %w", err)
	}

	offered := make([]string, 0, len(ev.AuthFactorsContext.AvailableUnifiedAuthFactors.Factors))
	for _, f := range ev.AuthFactorsContext.AvailableUnifiedAuthFactors.Factors {
		if f.FactorType == "platform" {
			return nil
		}

		offered = append(offered, f.FactorType)
	}

	return fmt.Errorf("no platform passkey offered by Duo (offered: %s)", strings.Join(offered, ","))
}

func (c *session) passkeyChallenge(ctx context.Context) (sessionID, challenge, rpID, credID string, err error) {
	ak, bf := url.QueryEscape(c.authkey), url.QueryEscape(browserFeatures)

	raw, err := c.get(ctx, "/auth/factors/passkey/initialization?authkey="+ak+"&browser_features="+bf+"&auth_method_type=platform")
	if err != nil {
		return "", "", "", "", fmt.Errorf("passkey init: %w", err)
	}

	var pi struct {
		SessionID string `json:"session_id"`
		CRO       struct {
			Challenge        string `json:"challenge"`
			RPID             string `json:"rpId"`
			AllowCredentials []struct {
				ID string `json:"id"`
			} `json:"allowCredentials"`
		} `json:"credential_request_options"`
	}
	if err := json.Unmarshal(raw, &pi); err != nil {
		return "", "", "", "", fmt.Errorf("passkey init decode: %w", err)
	}

	if len(pi.CRO.AllowCredentials) == 0 {
		return "", "", "", "", fmt.Errorf("no passkey credentials offered by Duo")
	}

	return pi.SessionID, pi.CRO.Challenge, pi.CRO.RPID, pi.CRO.AllowCredentials[0].ID, nil
}

func (c *session) submitAssertion(ctx context.Context, sessionID, credID string, a *assertion) error {
	body := map[string]any{
		"authkey":          c.authkey,
		"auth_method_type": "platform",
		"session_id":       sessionID,
		"saw_good_news":    false,
		"result": map[string]any{
			"public_key_credential": map[string]any{
				"id":                      credID,
				"type":                    "public-key",
				"authenticatorAttachment": "platform",
				"response": map[string]any{
					"authenticatorData": base64.StdEncoding.EncodeToString(a.AuthenticatorData),
					"clientDataJSON":    base64.StdEncoding.EncodeToString(a.ClientDataJSON),
					"signature":         base64.StdEncoding.EncodeToString(a.Signature),
					"userHandle":        nil,
				},
				"extensionResults": map[string]any{},
			},
		},
	}

	raw, err := c.post(ctx, "/auth/factors/passkey", body)
	if err != nil {
		return fmt.Errorf("passkey answer: %w", err)
	}

	var r struct {
		AuthnEvaluation struct {
			IsAllowed  bool `json:"is_allowed"`
			StatusEnum int  `json:"status_enum"`
		} `json:"authn_evaluation"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return fmt.Errorf("passkey answer decode: %w", err)
	}

	if !r.AuthnEvaluation.IsAllowed {
		return fmt.Errorf("passkey rejected by Duo (status_enum=%d)", r.AuthnEvaluation.StatusEnum)
	}

	return nil
}

func (c *session) finalize(ctx context.Context) (string, error) {
	if _, err := c.post(ctx, "/auth/browser_trust", map[string]any{"is_trusted": false, "authkey": c.authkey}); err != nil {
		return "", fmt.Errorf("browser_trust: %w", err)
	}

	raw, err := c.get(ctx, "/auth/finalize_auth?authkey="+url.QueryEscape(c.authkey))
	if err != nil {
		return "", fmt.Errorf("finalize_auth: %w", err)
	}

	var f struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return "", fmt.Errorf("finalize_auth decode: %w", err)
	}

	if f.URL == "" {
		return "", fmt.Errorf("finalize_auth returned no redirect url")
	}

	return f.URL, nil
}

func (c *session) get(ctx context.Context, path string) (json.RawMessage, error) {
	return c.do(ctx, http.MethodGet, path, nil)
}

func (c *session) post(ctx context.Context, path string, body any) (json.RawMessage, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal body: %w", err)
	}

	return c.do(ctx, http.MethodPost, path, raw)
}

func (c *session) do(ctx context.Context, method, path string, body []byte) (json.RawMessage, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}

	req, err := http.NewRequestWithContext(ctx, method, "https://"+c.apiHost+"/prompt/"+c.sid+path, rdr)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}

	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Duo-Req-Trace-Group", c.rtg)

	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request: %w", err)
	}

	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	base := path
	if i := strings.IndexByte(base, '?'); i >= 0 {
		base = base[:i]
	}

	var env struct {
		Stat     string          `json:"stat"`
		Response json.RawMessage `json:"response"`
		Message  string          `json:"message"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("%s: bad json (status %d): %s", base, resp.StatusCode, truncate(raw, 200))
	}

	if env.Stat != "OK" {
		return nil, fmt.Errorf("%s: stat=%s status=%d %s", base, env.Stat, resp.StatusCode, env.Message)
	}

	return env.Response, nil
}

func truncate(b []byte, n int) string {
	if len(b) > n {
		return string(b[:n]) + "..."
	}

	return string(b)
}
