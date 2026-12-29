package mitm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/gesop0n/security-poc/internal/server"
)

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("failed to parse url %q: %v", raw, err)
	}
	return u
}

// newTestTLSServer は毎回新しい秘密鍵と自己署名証明書を生成して TLS サーバーを起動する。
// httptest.NewTLSServer は標準ライブラリ内の固定証明書を使い回すため、
// 正規サーバーと MITM プロキシで異なる証明書を再現する用途では個別に生成する。
func newTestTLSServer(t *testing.T, handler http.Handler) (*httptest.Server, *x509.Certificate) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("failed to generate serial: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{derBytes},
			PrivateKey:  priv,
			Leaf:        cert,
		}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	return srv, cert
}

func newClientTrusting(cert *x509.Certificate) *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs: pool,
			},
		},
	}
}

func postSecret(t *testing.T, client *http.Client, baseURL, auth string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, baseURL+"/secret", nil)
	if err != nil {
		t.Fatalf("failed to create request: %v", err)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	return client.Do(req)
}

func decodeMessage(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()

	var body map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode JSON: %v", err)
	}
	return body["message"]
}

func TestMITM_HTTP_StealsTokenAndTampersResponse(t *testing.T) {
	origin := httptest.NewServer(server.NewHandler())
	defer origin.Close()

	var stolenAuth string
	attacker := httptest.NewServer(NewProxy(
		mustParseURL(t, origin.URL),
		origin.Client().Transport,
		func(auth string) { stolenAuth = auth },
	))
	defer attacker.Close()

	const wantAuth = "Bearer my-secret-token"
	resp, err := postSecret(t, attacker.Client(), attacker.URL, wantAuth)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	if got := decodeMessage(t, resp); got != "tampered-by-mitm" {
		t.Errorf("message = %q, want %q", got, "tampered-by-mitm")
	}
	if stolenAuth != wantAuth {
		t.Errorf("stolen auth = %q, want %q", stolenAuth, wantAuth)
	}
}

func TestMITM_HTTP_DoesNotTamperUnauthorized(t *testing.T) {
	origin := httptest.NewServer(server.NewHandler())
	defer origin.Close()

	attacker := httptest.NewServer(NewProxy(
		mustParseURL(t, origin.URL),
		origin.Client().Transport,
		nil,
	))
	defer attacker.Close()

	resp, err := postSecret(t, attacker.Client(), attacker.URL, "")
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusUnauthorized)
	}
}

func TestMITM_HTTPS_DirectWithValidCertSucceeds(t *testing.T) {
	origin, originCert := newTestTLSServer(t, server.NewHandler())

	// 正規サーバーの証明書を信頼するクライアントで直接接続する
	client := newClientTrusting(originCert)
	resp, err := postSecret(t, client, origin.URL, "Bearer my-secret-token")
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	if got := decodeMessage(t, resp); got != "top-secret-data" {
		t.Errorf("message = %q, want %q", got, "top-secret-data")
	}
}

func TestMITM_HTTPS_BlockedWhenCertVerified(t *testing.T) {
	origin, originCert := newTestTLSServer(t, server.NewHandler())

	stolenCalled := false
	// 正規サーバーとは別の秘密鍵・偽証明書で MITM プロキシを起動する
	attacker, _ := newTestTLSServer(t, NewProxy(
		mustParseURL(t, origin.URL),
		newClientTrusting(originCert).Transport,
		func(string) { stolenCalled = true },
	))

	// 正規サーバーの証明書だけを信頼するクライアントで MITM へ接続する
	client := newClientTrusting(originCert)
	resp, err := postSecret(t, client, attacker.URL, "Bearer my-secret-token")
	if err == nil {
		resp.Body.Close()
		t.Fatal("expected TLS verification error, but request succeeded")
	}

	var unknownAuthErr x509.UnknownAuthorityError
	if !errors.As(err, &unknownAuthErr) {
		t.Errorf("error = %T (%v), want x509.UnknownAuthorityError", err, err)
	}
	if stolenCalled {
		t.Error("MITM received request despite TLS verification failure")
	}
}

func TestMITM_HTTPS_SucceedsWhenInsecureSkipVerify(t *testing.T) {
	origin, originCert := newTestTLSServer(t, server.NewHandler())

	var stolenAuth string
	attacker, _ := newTestTLSServer(t, NewProxy(
		mustParseURL(t, origin.URL),
		newClientTrusting(originCert).Transport,
		func(auth string) { stolenAuth = auth },
	))

	// 証明書検証をスキップする危険なクライアント
	insecureClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
			},
		},
	}

	const wantAuth = "Bearer my-secret-token"
	resp, err := postSecret(t, insecureClient, attacker.URL, wantAuth)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	if got := decodeMessage(t, resp); got != "tampered-by-mitm" {
		t.Errorf("message = %q, want %q", got, "tampered-by-mitm")
	}
	if stolenAuth != wantAuth {
		t.Errorf("stolen auth = %q, want %q", stolenAuth, wantAuth)
	}
}
