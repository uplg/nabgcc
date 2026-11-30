// A TLS 1.3 server on Go's crypto/tls (the stack Caddy is built on),
// for lapin's interoperability tests: cert.pem and key.pem from the
// current directory, the port as its argument. It answers every request
// with what it negotiated.
package main

import (
	"crypto/tls"
	"fmt"
	"log"
	"net/http"
	"os"
)

func main() {
	cert, err := tls.LoadX509KeyPair("cert.pem", "key.pem")
	if err != nil {
		log.Fatal(err)
	}
	names := map[tls.CurveID]string{tls.CurveP256: "CurveP256", tls.X25519: "X25519"}
	server := &http.Server{
		Addr: "127.0.0.1:" + os.Args[1],
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s := r.TLS
			fmt.Fprintf(w, "TLS 1.3 %s %s\n", tls.CipherSuiteName(s.CipherSuite), names[s.CurveID])
		}),
	}
	log.Fatal(server.ListenAndServeTLS("", ""))
}
