// Single-use lab receiver. No body, credentials or URLs in logs.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"regexp"
	"sync"
	"time"
)

func main() {
	var c struct{ Receiver, Vm, Path string }
	b, e := os.ReadFile("scripts/lab/lab.json")
	if e != nil {
		panic(e)
	}
	if json.Unmarshal(b, &c) != nil || c.Receiver != "192.168.238.1:8001" || c.Vm != "192.168.238.20" || c.Path != "/task5" {
		panic("unexpected network")
	}
	l, e := net.Listen("tcp4", c.Receiver)
	if e != nil {
		panic(e)
	}
	var mu sync.Mutex
	seen := map[string]bool{}
	server := &http.Server{ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, MaxHeaderBytes: 8192}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		if ip != c.Vm || r.Method != "POST" || r.URL.RequestURI() != c.Path {
			w.WriteHeader(403)
			return
		}
		var data struct {
			Sid    string
			Result map[string]any
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&data) != nil || !regexp.MustCompile("^[A-Za-z0-9._:-]{1,250}$").MatchString(data.Sid) {
			w.WriteHeader(400)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		json.NewEncoder(os.Stdout).Encode(map[string]any{"utc": time.Now().UTC(), "sid": data.Sid, "first_row": len(data.Result) > 0, "repeat_sid": seen[data.Sid]})
		seen[data.Sid] = true
		w.WriteHeader(200)
	})
	time.AfterFunc(180*time.Second, func() { server.Shutdown(context.Background()) })
	fmt.Fprintln(os.Stderr, "ready, automatic stop after 180 s")
	if e = server.Serve(l); e != http.ErrServerClosed {
		panic(e)
	}
}
