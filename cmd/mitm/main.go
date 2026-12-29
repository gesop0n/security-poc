package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"log"
	"net/http"
	"net/url"
	"os"

	"github.com/gesop0n/security-poc/internal/mitm"
)

func main() {
	useTLS := flag.Bool("tls", false, "HTTPS で起動する")
	flag.Parse()

	if *useTLS {
		target, err := url.Parse("https://localhost:8001")
		if err != nil {
			log.Fatal(err)
		}
		proxy := mitm.NewProxy(target, newTLSTransport("cert/server.crt"), nil)

		log.Println("MITM listening on https://localhost:9001 -> https://localhost:8001")
		log.Fatal(http.ListenAndServeTLS(":9001", "cert/mitm.crt", "cert/mitm.key", proxy))
	} else {
		target, err := url.Parse("http://localhost:8000")
		if err != nil {
			log.Fatal(err)
		}
		proxy := mitm.NewProxy(target, http.DefaultTransport, nil)

		log.Println("MITM listening on http://localhost:9000 -> http://localhost:8000")
		log.Fatal(http.ListenAndServe(":9000", proxy))
	}
}

func newTLSTransport(certPath string) *http.Transport {
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		log.Fatal(err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		log.Fatalf("failed to parse cert: %s", certPath)
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{
		RootCAs: pool,
	}
	return transport
}
