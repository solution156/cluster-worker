package kubeblocks

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	core "github.com/solution156/dbaas-control-plane/workercontract"
)

func certificateJob() core.Job {
	return core.Job{Kind: "CREATE", Fence: 1, InstanceID: "40000000-0000-4000-8000-000000000001", Namespace: "tenant-a", ResourceName: "db-40000000-0000-4000-8000-000000000001", Spec: json.RawMessage(`{"x-dbaas-tls":"instance-v1"}`)}
}
func TestCertificateCreateDoesNotSendStatus(t *testing.T) {
	want, err := certificateIntent(certificateJob(), "tenant-lab-ca", "cluster.local")
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	var request map[string]any
	if err = json.Unmarshal(b, &request); err != nil {
		t.Fatal(err)
	}
	if _, exists := request["status"]; exists {
		t.Fatal("create request must not set status")
	}
}
func certificateFixture(t *testing.T) (*CertificateClient, *http.Server, func() (int, int)) {
	t.Helper()
	var mu sync.Mutex
	var resource map[string]any
	get, post := 0, 0
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer fixture-token" {
			t.Error("missing bearer")
			w.WriteHeader(401)
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/apis/cert-manager.io/v1/namespaces/tenant-a/certificates") {
			t.Errorf("unexpected route %s", r.URL.Path)
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			get++
			if resource == nil {
				w.WriteHeader(404)
				return
			}
			_ = json.NewEncoder(w).Encode(resource)
			return
		}
		if r.Method == http.MethodPost {
			post++
			if resource != nil {
				w.WriteHeader(409)
				return
			}
			if json.NewDecoder(r.Body).Decode(&resource) != nil {
				t.Error("bad request")
				w.WriteHeader(400)
				return
			}
			m := resource["metadata"].(map[string]any)
			m["uid"] = "fixture-uid"
			m["generation"] = float64(1)
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(resource)
			return
		}
		t.Errorf("unexpected method %s", r.Method)
		w.WriteHeader(405)
	}))
	t.Cleanup(s.Close)
	c := &CertificateClient{BaseURL: s.URL, HTTP: s.Client(), Token: func() (string, error) { return "fixture-token", nil }, IssuerName: "tenant-lab-ca", ClusterDomain: "cluster.local"}
	return c, s.Config, func() (int, int) { mu.Lock(); defer mu.Unlock(); return get, post }
}
func TestCertificateCreateAndRetryDoesNotDuplicate(t *testing.T) {
	c, _, counts := certificateFixture(t)
	j := certificateJob()
	r, e := c.EnsureCertificate(context.Background(), j)
	if e != nil || r.Blocked || r.Ready {
		t.Fatalf("first request %+v %v", r, e)
	}
	r, e = c.EnsureCertificate(context.Background(), j)
	if e != nil || r.Blocked || r.Ready {
		t.Fatalf("retry %+v %v", r, e)
	}
	g, p := counts()
	if g != 2 || p != 1 {
		t.Fatalf("GET=%d POST=%d", g, p)
	}
}
func TestCertificateRejectsForeignSpecAndDeletion(t *testing.T) {
	for _, mutate := range []func(map[string]any){
		func(x map[string]any) { x["spec"].(map[string]any)["secretName"] = "other" },
		func(x map[string]any) { x["spec"].(map[string]any)["uris"] = []string{"spiffe://other-tenant"} },
		func(x map[string]any) { x["spec"].(map[string]any)["ipAddresses"] = []string{"127.0.0.1"} },
		func(x map[string]any) { x["spec"].(map[string]any)["commonName"] = "other.example" },
		func(x map[string]any) { x["spec"].(map[string]any)["dnsNames"] = []string{"wrong.example"} },
		func(x map[string]any) { x["spec"].(map[string]any)["issuerRef"].(map[string]any)["name"] = "other" },
		func(x map[string]any) { x["metadata"].(map[string]any)["namespace"] = "other" },
		func(x map[string]any) {
			x["metadata"].(map[string]any)["labels"].(map[string]any)["dbaas.platform/instance"] = "other"
		},
		func(x map[string]any) { x["metadata"].(map[string]any)["deletionTimestamp"] = "2026-01-01T00:00:00Z" },
	} {
		t.Run("drift", func(t *testing.T) {
			j := certificateJob()
			want, e := certificateIntent(j, "tenant-lab-ca", "cluster.local")
			if e != nil {
				t.Fatal(e)
			}
			b, _ := json.Marshal(want)
			var obj map[string]any
			_ = json.Unmarshal(b, &obj)
			obj["metadata"].(map[string]any)["uid"] = "fixture-uid"
			obj["metadata"].(map[string]any)["generation"] = float64(1)
			mutate(obj)
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Error("unexpected write")
				}
				_ = json.NewEncoder(w).Encode(obj)
			}))
			defer s.Close()
			c := CertificateClient{BaseURL: s.URL, HTTP: s.Client(), Token: func() (string, error) { return "x", nil }, IssuerName: "tenant-lab-ca", ClusterDomain: "cluster.local"}
			r, e := c.EnsureCertificate(context.Background(), j)
			if e != nil || !r.Blocked || r.Ready {
				t.Fatalf("expected blocked %+v %v", r, e)
			}
		})
	}
}
func TestCertificateRejectsInvalidJobAndNeverWritesOnReconcileMissing(t *testing.T) {
	c, _, counts := certificateFixture(t)
	j := certificateJob()
	j.Kind = "RECONCILE"
	j.RemoteUID = "previous-uid"
	r, e := c.EnsureCertificate(context.Background(), j)
	if e != nil || !r.Blocked {
		t.Fatalf("missing reconcile %+v %v", r, e)
	}
	_, p := counts()
	if p != 0 {
		t.Fatal("reconcile wrote")
	}
	j = certificateJob()
	j.Namespace = "../other"
	_, e = c.EnsureCertificate(context.Background(), j)
	if e == nil {
		t.Fatal("invalid namespace accepted")
	}
	_, p = counts()
	if p != 0 {
		t.Fatal("invalid job wrote")
	}
}
func TestCertificateReadyRequiresCurrentObservedGeneration(t *testing.T) {
	j := certificateJob()
	want, e := certificateIntent(j, "tenant-lab-ca", "cluster.local")
	if e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(want)
	var obj map[string]any
	_ = json.Unmarshal(b, &obj)
	m := obj["metadata"].(map[string]any)
	m["uid"] = "fixture-uid"
	m["generation"] = float64(2)
	obj["status"] = map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True", "observedGeneration": float64(1)}}}
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _ = json.NewEncoder(w).Encode(obj) }))
	defer s.Close()
	c := CertificateClient{BaseURL: s.URL, HTTP: s.Client(), Token: func() (string, error) { return "x", nil }, IssuerName: "tenant-lab-ca", ClusterDomain: "cluster.local"}
	r, e := c.EnsureCertificate(context.Background(), j)
	if e != nil || r.Ready || r.Blocked {
		t.Fatalf("stale %+v %v", r, e)
	}
	obj["status"].(map[string]any)["conditions"].([]any)[0].(map[string]any)["observedGeneration"] = float64(2)
	r, e = c.EnsureCertificate(context.Background(), j)
	if e != nil || !r.Ready || r.Blocked {
		t.Fatalf("ready %+v %v", r, e)
	}
}
