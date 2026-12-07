package kubeblocks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCertificateConflictReadback(t *testing.T) {
	j := certificateJob()
	var obj map[string]any
	gets, posts := 0, 0
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			gets++
			if gets == 1 {
				w.WriteHeader(404)
				return
			}
			_ = json.NewEncoder(w).Encode(obj)
			return
		}
		posts++
		if json.NewDecoder(r.Body).Decode(&obj) != nil {
			t.Error("invalid body")
		}
		m := obj["metadata"].(map[string]any)
		m["uid"] = "fixture"
		m["generation"] = float64(1)
		w.WriteHeader(409)
	}))
	defer s.Close()
	c := CertificateClient{BaseURL: s.URL, HTTP: s.Client(), Token: func() (string, error) { return "x", nil }, IssuerName: "tenant-lab-ca", ClusterDomain: "cluster.local"}
	r, e := c.EnsureCertificate(context.Background(), j)
	if e != nil || r.Blocked || r.Ready || gets != 2 || posts != 1 {
		t.Fatalf("result=%+v error=%v GET=%d POST=%d", r, e, gets, posts)
	}
}
func TestCertificateLostResponseRetryIsReadOnly(t *testing.T) {
	j := certificateJob()
	var obj map[string]any
	gets, posts := 0, 0
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			gets++
			if obj == nil {
				w.WriteHeader(404)
				return
			}
			_ = json.NewEncoder(w).Encode(obj)
			return
		}
		posts++
		if json.NewDecoder(r.Body).Decode(&obj) != nil {
			t.Error("invalid body")
		}
		m := obj["metadata"].(map[string]any)
		m["uid"] = "fixture"
		m["generation"] = float64(1)
		h := w.(http.Hijacker)
		conn, _, err := h.Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}))
	defer s.Close()
	c := CertificateClient{BaseURL: s.URL, HTTP: s.Client(), Token: func() (string, error) { return "x", nil }, IssuerName: "tenant-lab-ca", ClusterDomain: "cluster.local"}
	if _, err := c.EnsureCertificate(context.Background(), j); err == nil {
		t.Fatal("lost response accepted")
	}
	r, err := c.EnsureCertificate(context.Background(), j)
	if err != nil || r.Blocked || r.Ready || gets != 2 || posts != 1 {
		t.Fatalf("result=%+v error=%v GET=%d POST=%d", r, err, gets, posts)
	}
}
func TestCertificateMalformedOversizedAndUntrustedTLS(t *testing.T) {
	for _, bad := range []string{"{", fmt.Sprintf(`{"data":%q}`, strings.Repeat("x", 2<<20))} {
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(bad)) }))
		c := CertificateClient{BaseURL: s.URL, HTTP: s.Client(), Token: func() (string, error) { return "x", nil }, IssuerName: "tenant-lab-ca", ClusterDomain: "cluster.local"}
		if _, err := c.EnsureCertificate(context.Background(), certificateJob()); err == nil {
			t.Error("malformed/oversized response accepted")
		}
		s.Close()
	}
	writes := 0
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { writes++; w.WriteHeader(404) }))
	defer s.Close()
	c := CertificateClient{BaseURL: s.URL, HTTP: &http.Client{}, Token: func() (string, error) { return "x", nil }, IssuerName: "tenant-lab-ca", ClusterDomain: "cluster.local"}
	if _, err := c.EnsureCertificate(context.Background(), certificateJob()); err == nil || writes != 0 {
		t.Fatal("untrusted TLS accepted")
	}
}
func TestCertificateNoTLSMarkerAndInvalidDomainRejected(t *testing.T) {
	c, _, counts := certificateFixture(t)
	j := certificateJob()
	j.Spec = []byte(`{}`)
	if _, err := c.EnsureCertificate(context.Background(), j); err == nil {
		t.Fatal("missing TLS marker accepted")
	}
	j = certificateJob()
	c.ClusterDomain = "cluster..local"
	if _, err := c.EnsureCertificate(context.Background(), j); err == nil {
		t.Fatal("invalid DNS suffix accepted")
	}
	g, p := counts()
	if g != 0 || p != 0 {
		t.Fatal("invalid intent made network calls")
	}
}
