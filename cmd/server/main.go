package main

import (
	"flag"
	"log"
	"net/http"

	"github.com/gesop0n/security-poc/internal/server"
)

func main() {
	useTLS := flag.Bool("tls", false, "HTTPS で起動する")
	redirect := flag.Bool("redirect", false, "HTTP (:8000) のリクエストを HTTPS (:8001) へ 308 リダイレクトする")
	flag.Parse()

	if *useTLS && *redirect {
		log.Fatal("-tls and -redirect cannot be used together")
	}

	if *useTLS {
		log.Println("listening on https://localhost:8001")
		log.Fatal(http.ListenAndServeTLS(":8001", "cert/server.crt", "cert/server.key", server.NewHandler()))
	}

	if *redirect {
		log.Println("listening on http://localhost:8000 (redirecting to https://localhost:8001)")
		log.Fatal(http.ListenAndServe(":8000", server.NewRedirectHandler("https://localhost:8001", nil)))
	}

	log.Println("listening on http://localhost:8000")
	log.Fatal(http.ListenAndServe(":8000", server.NewHandler()))
}
