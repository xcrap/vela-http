// Independent standard-library peer for go_interop.py. No external modules.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func checkProtocol(state *tls.ConnectionState, major int) {
	if state == nil || state.NegotiatedProtocol != "h2" || state.Version != tls.VersionTLS13 || major != 2 {
		log.Fatal("expected HTTP/2 over TLS 1.3")
	}
}

func serve() {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	check(err)
	var lock sync.Mutex
	var peer string
	seen := make(map[string]bool)
	released := make(chan struct{})
	done := make(chan struct{}, 4)
	server := &http.Server{TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkProtocol(r.TLS, r.ProtoMajor)
		path := r.URL.Path
		lock.Lock()
		if peer == "" {
			peer = r.RemoteAddr
		}
		if r.RemoteAddr != peer || r.Method != "GET" || seen[path] {
			log.Fatal("expected distinct requests on one connection")
		}
		seen[path] = true
		lock.Unlock()
		// The client must consume the prefix and finish /1 before issuing /3.
		// Until then /0 and /2 remain live on that same connection.
		switch path {
		case "/0":
			_, err := io.WriteString(w, "0")
			check(err)
			w.(http.Flusher).Flush()
			<-released
			_, err = io.WriteString(w, "-ok")
			check(err)
		case "/1", "/2", "/3":
			if path == "/2" {
				<-released
			}
			if path == "/3" {
				close(released)
			}
			_, err := io.WriteString(w, path[1:]+"-ok")
			check(err)
		default:
			log.Fatal("unexpected request: ", path)
		}
		done <- struct{}{}
	})
	go func() {
		if err := server.ServeTLS(listener, "server.pem", "server.key"); err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}()
	check(os.WriteFile("port", []byte(fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)), 0600))
	for i := 0; i < 4; i++ {
		<-done
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	check(server.Shutdown(ctx))
}

func client(port string) {
	pem, err := os.ReadFile("ca.pem")
	check(err)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		log.Fatal("bad CA")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}, ForceAttemptHTTP2: true, MaxConnsPerHost: 1}
	defer transport.CloseIdleConnections()
	c := &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	url := "https://127.0.0.1:" + port
	verify := func(r *http.Response, err error) *http.Response {
		check(err)
		checkProtocol(r.TLS, r.ProtoMajor)
		if r.StatusCode != 200 || len(r.TLS.VerifiedChains) == 0 {
			log.Fatal("unexpected response: ", r.Status)
		}
		return r
	}
	first := verify(c.Get(url + "/0"))
	defer first.Body.Close()
	var head [1]byte
	_, err = io.ReadFull(first.Body, head[:])
	check(err)
	if head[0] != '0' {
		log.Fatal("wrong prefix")
	}
	// Cross both initial HTTP/2 flow-control windows while /0 is open.
	data := bytes.Repeat([]byte("abcd1234"), 12000)
	second := verify(c.Post(url+"/1", "text/plain", bytes.NewReader(data)))
	defer second.Body.Close()
	echoed, err := io.ReadAll(second.Body)
	check(err)
	if !bytes.Equal(echoed, data) {
		log.Fatal("echo mismatch")
	}
	tail, err := io.ReadAll(first.Body)
	check(err)
	if string(tail) != "-ok" {
		log.Fatal("wrong suffix")
	}
}

func main() {
	if len(os.Args) == 1 {
		serve()
	} else {
		client(os.Args[1])
	}
}
