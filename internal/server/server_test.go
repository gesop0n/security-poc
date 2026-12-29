package server

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSecret_Authorized(t *testing.T) {
	handler := NewHandler()

	req := httptest.NewRequest(http.MethodPost, "/secret", nil)
	req.Header.Set("Authorization", "Bearer my-secret-token")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want %q", got, "application/json")
	}

	var body map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode JSON: %v", err)
	}
	if body["message"] != "top-secret-data" {
		t.Errorf("message = %q, want %q", body["message"], "top-secret-data")
	}
}

func TestSecret_Unauthorized(t *testing.T) {
	tests := []struct {
		name string
		auth string
	}{
		{name: "Authorization ヘッダーなし", auth: ""},
		{name: "Bearer 以外", auth: "Basic dXNlcjpwYXNz"},
		{name: "トークンが空", auth: "Bearer"},
		{name: "トークンが空白のみ", auth: "Bearer    "},
	}
	handler := NewHandler()

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/secret", nil)
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Errorf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
			}
			if got := rec.Header().Get("WWW-Authenticate"); got != "Bearer" {
				t.Errorf("WWW-Authenticate = %q, want %q", got, "Bearer")
			}
		})
	}
}

func TestHSTS_OnlySetOnHTTPS(t *testing.T) {
	handler := NewHandler()

	t.Run("HTTP では HSTS ヘッダーを付与しない", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/secret", nil)
		req.Header.Set("Authorization", "Bearer my-secret-token")
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if got := rec.Header().Get("Strict-Transport-Security"); got != "" {
			t.Errorf("Strict-Transport-Security = %q, want empty on HTTP", got)
		}
	})

	t.Run("HTTPS では HSTS ヘッダーを付与する", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/secret", nil)
		req.Header.Set("Authorization", "Bearer my-secret-token")
		req.TLS = &tls.ConnectionState{}
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if got := rec.Header().Get("Strict-Transport-Security"); got != HSTSHeaderValue {
			t.Errorf("Strict-Transport-Security = %q, want %q", got, HSTSHeaderValue)
		}
	})
}

func TestRedirect_ExposesTokenOnInitialHTTPRequest(t *testing.T) {
	var leakedAuth string
	handler := NewRedirectHandler("https://localhost:8001", func(auth string) {
		leakedAuth = auth
	})

	const wantAuth = "Bearer my-secret-token"
	req := httptest.NewRequest(http.MethodPost, "/secret?mode=test", nil)
	req.Header.Set("Authorization", wantAuth)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusPermanentRedirect {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusPermanentRedirect)
	}
	if got := rec.Header().Get("Location"); got != "https://localhost:8001/secret?mode=test" {
		t.Errorf("Location = %q, want %q", got, "https://localhost:8001/secret?mode=test")
	}
	if leakedAuth != wantAuth {
		t.Errorf("leaked auth = %q, want %q", leakedAuth, wantAuth)
	}
}

func TestRedirect_EndToEnd_LeaksOnInitialHTTPAndReachesHTTPS(t *testing.T) {
	httpsSrv := httptest.NewTLSServer(NewHandler())
	defer httpsSrv.Close()

	var leakedAuth string
	httpSrv := httptest.NewServer(NewRedirectHandler(httpsSrv.URL, func(auth string) {
		leakedAuth = auth
	}))
	defer httpSrv.Close()

	const wantAuth = "Bearer my-secret-token"
	req, err := http.NewRequest(http.MethodPost, httpSrv.URL+"/secret", nil)
	if err != nil {
		t.Fatalf("failed to create request: %v", err)
	}
	req.Header.Set("Authorization", wantAuth)

	resp, err := httpsSrv.Client().Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	// リダイレクトが返る前に初回 HTTP リクエストでトークンが平文送信されている
	if leakedAuth != wantAuth {
		t.Errorf("leaked auth on initial HTTP = %q, want %q", leakedAuth, wantAuth)
	}

	// 最終的には HTTPS サーバーへ到達し、HSTS ヘッダー付きで応答が返る
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("final status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	if got := resp.Header.Get("Strict-Transport-Security"); got != HSTSHeaderValue {
		t.Errorf("Strict-Transport-Security = %q, want %q", got, HSTSHeaderValue)
	}
}
