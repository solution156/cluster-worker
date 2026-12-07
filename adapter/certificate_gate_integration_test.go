package kubeblocks

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestGatedRuntimeRealAdaptersHTTPS(t *testing.T) {
	j := certificateJob()
	j.Spec = json.RawMessage(`{"clusterDef":"postgresql","componentSpecs":[{"name":"postgresql"}],"x-dbaas-tls":"instance-v1"}`)
	var mu sync.Mutex
	var cert, cluster map[string]any
	certPosts, clusterPosts := 0, 0
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer fixture-token" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		isCert := strings.HasPrefix(r.URL.Path, "/apis/cert-manager.io/v1/namespaces/tenant-a/certificates")
		isCluster := strings.HasPrefix(r.URL.Path, "/apis/apps.kubeblocks.io/v1/namespaces/tenant-a/clusters")
		if !isCert && !isCluster {
			t.Error("unexpected API route")
			w.WriteHeader(404)
			return
		}
		current := &cluster
		if isCert {
			current = &cert
		}
		switch r.Method {
		case http.MethodGet:
			if *current == nil {
				w.WriteHeader(404)
				return
			}
			_ = json.NewEncoder(w).Encode(*current)
		case http.MethodPost:
			if *current != nil {
				w.WriteHeader(409)
				return
			}
			var v map[string]any
			if json.NewDecoder(r.Body).Decode(&v) != nil {
				t.Error("invalid fixture body")
				w.WriteHeader(400)
				return
			}
			m := v["metadata"].(map[string]any)
			m["uid"] = "fixture-uid"
			m["generation"] = float64(1)
			if isCert {
				certPosts++
			} else {
				clusterPosts++
				v["status"] = map[string]any{"phase": "Running", "observedGeneration": 1}
			}
			*current = v
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(v)
		default:
			t.Error("unexpected method")
			w.WriteHeader(405)
		}
	}))
	defer s.Close()
	token := func() (string, error) { return "fixture-token", nil }
	rt := CertificateGatedRuntime{Certificates: CertificateClient{BaseURL: s.URL, HTTP: s.Client(), Token: token, IssuerName: "tenant-lab-ca", ClusterDomain: "cluster.local"}, Runtime: Client{BaseURL: s.URL, HTTP: s.Client(), Token: token}}
	o, err := rt.Ensure(context.Background(), j)
	if err != nil || o.Ready || o.Blocked || certPosts != 1 || clusterPosts != 0 {
		t.Fatalf("pending %+v err=%v cert=%d cluster=%d", o, err, certPosts, clusterPosts)
	}
	mu.Lock()
	cert["status"] = map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True", "observedGeneration": 1}}}
	mu.Unlock()
	o, err = rt.Ensure(context.Background(), j)
	if err != nil || !o.Ready || o.Blocked || certPosts != 1 || clusterPosts != 1 {
		t.Fatalf("ready %+v err=%v cert=%d cluster=%d", o, err, certPosts, clusterPosts)
	}
	o, err = rt.Ensure(context.Background(), j)
	if err != nil || !o.Ready || certPosts != 1 || clusterPosts != 1 {
		t.Fatalf("retry %+v err=%v cert=%d cluster=%d", o, err, certPosts, clusterPosts)
	}
	mu.Lock()
	cert["spec"].(map[string]any)["uris"] = []string{"spiffe://outside"}
	mu.Unlock()
	o, err = rt.Ensure(context.Background(), j)
	if err != nil || !o.Blocked || clusterPosts != 1 {
		t.Fatalf("drift %+v err=%v cert=%d cluster=%d", o, err, certPosts, clusterPosts)
	}
}
