package main

import (
	"crypto/tls"
	"encoding/base64"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	staticPath := "./dist"
	if _, err := os.Stat(staticPath); os.IsNotExist(err) {
		log.Fatalf("Error: dist folder not found.")
	}

	// 1. Setup HTTPS Proxy for OpenSearch (env override for Docker networking)
	osAddr := os.Getenv("OPENSEARCH_ADDR")
	if osAddr == "" {
		osAddr = "https://localhost:9200"
	}
	target, _ := url.Parse(osAddr)
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}

	// 2. Auth Header Generation (admin / SecretPassword)
	auth := base64.StdEncoding.EncodeToString([]byte("admin:SecretPassword"))

	// 3. Routing Logic
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api") {
			r.URL.Path = strings.TrimPrefix(r.URL.Path, "/api")
			// Inject Authorization Header automatically
			r.Header.Set("Authorization", "Basic "+auth)
			proxy.ServeHTTP(w, r)
			return
		}

		fullPath := filepath.Join(staticPath, r.URL.Path)
		if strings.HasSuffix(r.URL.Path, ".css") {
			w.Header().Set("Content-Type", "text/css")
		} else if strings.HasSuffix(r.URL.Path, ".js") {
			w.Header().Set("Content-Type", "application/javascript")
		}

		info, err := os.Stat(fullPath)
		if os.IsNotExist(err) || info.IsDir() {
			http.ServeFile(w, r, filepath.Join(staticPath, "index.html"))
			return
		}
		http.FileServer(http.Dir(staticPath)).ServeHTTP(w, r)
	})

	log.Println("SOC Dashboard Host (Auto-Auth) active on :5173")
	log.Fatal(http.ListenAndServe(":5173", nil))
}
