package kubeblocks

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	core "github.com/solution156/dbaas-control-plane/workercontract"
)

// The first worker dies after the API server persists the Cluster but before
// receiving its response. The next worker must adopt the same object by GET.
func TestRestartAfterAcceptedCreateDoesNotCreateAnotherCluster(t *testing.T) {
	const collection = "/apis/apps.kubeblocks.io/v1/namespaces/db-test/clusters"
	const id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	job := core.Job{Kind: "CREATE", Fence: 1, InstanceID: id, Namespace: "db-test", ResourceName: "db-" + id,
		Spec: json.RawMessage(`{"clusterDef":"postgresql","componentSpecs":[{"name":"postgresql","replicas":1}],"x-dbaas-tls":"instance-v1"}`)}
	var saved map[string]any
	gets, posts := 0, 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == collection+"/"+job.ResourceName:
			gets++
			if saved == nil {
				http.NotFound(w, r)
				return
			}
			if err := json.NewEncoder(w).Encode(saved); err != nil {
				t.Error(err)
			}
		case r.Method == http.MethodPost && r.URL.Path == collection:
			posts++
			if posts != 1 {
				t.Error("unexpected duplicate create")
				w.WriteHeader(http.StatusConflict)
				return
			}
			if err := json.NewDecoder(r.Body).Decode(&saved); err != nil {
				t.Error(err)
				return
			}
			metadata := saved["metadata"].(map[string]any)
			metadata["uid"], metadata["generation"] = "fixture-uid", 1
			saved["status"] = map[string]any{"phase": "Running", "observedGeneration": 1}
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close()
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	client := Client{BaseURL: srv.URL, HTTP: srv.Client(), Token: func() (string, error) { return "fixture", nil }}
	if _, err := client.Ensure(context.Background(), job); err == nil {
		t.Fatal("expected lost response")
	}
	job.Fence++
	obs, err := client.Ensure(context.Background(), job)
	if err != nil || !obs.Ready || obs.UID != "fixture-uid" || gets != 2 || posts != 1 {
		t.Fatalf("readoption: observation=%+v err=%v GET=%d POST=%d", obs, err, gets, posts)
	}
}
