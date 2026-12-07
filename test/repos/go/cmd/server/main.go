// Command server serves the API over TLS.
package main

import (
	"crypto/tls"
	"log"
	"net/http"
)

func main() {
	srv := &http.Server{
		Addr: ":8443",
		TLSConfig: &tls.Config{
			MinVersion:       tls.VersionTLS10,
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		},
	}
	log.Fatal(srv.ListenAndServeTLS("server.crt", "server.key"))
}
