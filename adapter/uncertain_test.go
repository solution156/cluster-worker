package kubeblocks

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	core "github.com/solution156/dbaas-control-plane/workercontract"
)

// A GET-only recovery can adopt an accepted CREATE whose response and UID were
// lost. In particular it must never retry POST when the API server says 404.
func TestUnknownUIDReconcileIsReadOnly(t *testing.T) {
	const id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	const collection = "/apis/apps.kubeblocks.io/v1/namespaces/db-test/clusters"
	job := core.Job{Kind: "CREATE", Fence: 1, InstanceID: id, Namespace: "db-test", ResourceName: "db-" + id,
		Spec: json.RawMessage(`{"clusterDef":"postgresql","componentSpecs":[{"name":"postgresql","replicas":1}],"x-dbaas-tls":"instance-v1"}`)}
	var saved map[string]any
	posts, gets := 0, 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == collection+"/"+job.ResourceName:
			gets++
			if saved == nil {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(saved)
		case r.Method == http.MethodPost && r.URL.Path == collection:
			posts++
			if json.NewDecoder(r.Body).Decode(&saved) != nil {
				t.Error("invalid fixture payload")
				return
			}
			metadata := saved["metadata"].(map[string]any)
			metadata["uid"], metadata["generation"] = "fixture-uid", 1
			saved["status"] = map[string]any{"phase": "Running", "observedGeneration": 1}
			conn, _, e := w.(http.Hijacker).Hijack()
			if e != nil {
				t.Error(e)
				return
			}
			_ = conn.Close()
		default:
			t.Errorf("unexpected method: %s", r.Method)
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	client := Client{BaseURL: srv.URL, HTTP: srv.Client(), Token: func() (string, error) { return "fixture", nil }}
	if _, err := client.Ensure(context.Background(), job); err == nil {
		t.Fatal("expected lost response")
	}
	job.Kind = "RECONCILE"
	job.Fence = 1
	got, err := client.Ensure(context.Background(), job)
	if err != nil || !got.Ready || got.UID != "fixture-uid" || posts != 1 || gets != 2 {
		t.Fatalf("adoption failed: obs=%+v err=%v gets=%d posts=%d", got, err, gets, posts)
	}
	// Matching name, owner and annotation are insufficient if actual spec differs.
	spec := saved["spec"].(map[string]any)
	spec["clusterDef"] = "mismatched-engine"
	got, err = client.Ensure(context.Background(), job)
	if err != nil || !got.Blocked || got.UID != "" || got.NoWrite || posts != 1 || gets != 3 {
		t.Fatalf("unknown UID + spec mismatch must not publish UID: obs=%+v err=%v GET=%d POST=%d", got, err, gets, posts)
	}
	// Preserve known-UID diagnostic behavior and the prior CREATE contract.
	job.RemoteUID = "fixture-uid"
	got, err = client.Ensure(context.Background(), job)
	if err != nil || !got.Blocked || got.UID != "fixture-uid" || posts != 1 || gets != 4 {
		t.Fatalf("known UID mismatch contract changed: obs=%+v err=%v GET=%d POST=%d", got, err, gets, posts)
	}
	job.Kind = "CREATE"
	job.RemoteUID = ""
	got, err = client.Ensure(context.Background(), job)
	if err != nil || !got.Blocked || got.UID != "fixture-uid" || posts != 1 || gets != 5 {
		t.Fatalf("CREATE mismatch contract changed: obs=%+v err=%v GET=%d POST=%d", got, err, gets, posts)
	}
	job.Kind = "RECONCILE"
	spec["clusterDef"] = "postgresql"
	// A name collision with an incorrect owner must never be adopted.
	meta := saved["metadata"].(map[string]any)
	labels := meta["labels"].(map[string]any)
	labels[ownerKey] = "unrelated-instance"
	got, err = client.Ensure(context.Background(), job)
	if err != nil || !got.Blocked || got.UID != "" || got.NoWrite || posts != 1 || gets != 6 {
		t.Fatalf("wrong owner must remain blocked: obs=%+v err=%v GET=%d POST=%d", got, err, gets, posts)
	}
	saved = nil
	got, err = client.Ensure(context.Background(), job)
	if err != nil || !got.Blocked || got.NoWrite || posts != 1 || gets != 7 {
		t.Fatalf("missing object must remain blocked without POST: obs=%+v err=%v gets=%d posts=%d", got, err, gets, posts)
	}
}
