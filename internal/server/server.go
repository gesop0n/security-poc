package server

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
)

const HSTSHeaderValue = "max-age=63072000; includeSubDomains"

func NewHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("POST /secret", func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		token, ok := strings.CutPrefix(auth, "Bearer ")
		if !ok || strings.TrimSpace(token) == "" {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"message": "top-secret-data",
		})
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// RFC 6797 に従い、HSTS ヘッダーは HTTPS（TLS 接続）のレスポンスにのみ付与する
		if r.TLS != nil {
			w.Header().Set("Strict-Transport-Security", HSTSHeaderValue)
		}
		mux.ServeHTTP(w, r)
	})
}

// NewRedirectHandler は HTTP リクエストを HTTPS 側へ 308 Permanent Redirect で転送する。
// リダイレクト前に初回 HTTP リクエストへ載った Authorization ヘッダーを記録できる。
func NewRedirectHandler(httpsBaseURL string, onReceived func(auth string)) http.Handler {
	base := strings.TrimRight(httpsBaseURL, "/")

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		log.Printf("[HTTP->HTTPS redirect] received plaintext request: %s %s Authorization=%q", r.Method, r.URL.RequestURI(), auth)
		if onReceived != nil {
			onReceived(auth)
		}

		target := base + r.URL.RequestURI()
		http.Redirect(w, r, target, http.StatusPermanentRedirect)
	})
}
