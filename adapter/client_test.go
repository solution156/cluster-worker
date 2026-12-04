package kubeblocks

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	core "github.com/solution156/dbaas-control-plane/workercontract"
)

func TestConflictIsVerifiedAndReadyRequiresCurrentGeneration(t *testing.T) {
	const base = "/apis/apps.kubeblocks.io/v1/namespaces/db-test/clusters"
	var saved map[string]any
	gets, posts := 0, 0
	fresh := false
	foreign := false
	drift := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Error("missing Kubernetes token")
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == "POST" && r.URL.Path == base:
			posts++
			if err := json.NewDecoder(r.Body).Decode(&saved); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			m := saved["metadata"].(map[string]any)
			m["uid"] = "uid-real"
			m["generation"] = 2
			if saved["spec"].(map[string]any)["terminationPolicy"] != "DoNotTerminate" {
				t.Error("deletion protection missing")
			}
			w.WriteHeader(http.StatusConflict)
		case r.Method == "GET" && r.URL.Path == base+"/db-test-id":
			gets++
			if saved == nil {
				w.WriteHeader(404)
				return
			}
			generation := 1
			if fresh {
				generation = 2
			}
			saved["status"] = map[string]any{"phase": "Running", "observedGeneration": generation}
			if foreign {
				saved["metadata"].(map[string]any)["labels"] = map[string]any{"dbaas.platform/instance": "foreign"}
			}
			if drift {
				saved["spec"].(map[string]any)["terminationPolicy"] = "Delete"
			}
			if err := json.NewEncoder(w).Encode(saved); err != nil {
				t.Error(err)
			}
		default:
			t.Errorf("unexpected route %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	c := Client{BaseURL: srv.URL, HTTP: srv.Client(), Token: func() (string, error) { return "test-token", nil }}
	job := core.Job{Kind: "CREATE", Fence: 1, InstanceID: "instance-id", Namespace: "db-test", ResourceName: "db-test-id", Spec: json.RawMessage(`{"componentSpecs":[{"name":"redis","replicas":1}]}`)}
	obs, err := c.Ensure(t.Context(), job)
	if err != nil || obs.UID != "uid-real" || obs.Ready || posts != 1 || gets != 2 {
		t.Fatalf("unexpected response: %#v %v GET %d POST %d", obs, err, gets, posts)
	}
	fresh = true
	obs, err = c.Ensure(context.Background(), job)
	if err != nil || !obs.Ready || posts != 1 {
		t.Fatalf("reconcile: %#v %v", obs, err)
	}
	drift = true
	obs, err = c.Ensure(t.Context(), job)
	if err != nil || !obs.Blocked || obs.Ready {
		t.Fatalf("spec drift was accepted: %#v %v", obs, err)
	}
	drift = false
	job.RemoteUID = "other-uid"
	obs, err = c.Ensure(t.Context(), job)
	if err != nil || !obs.Blocked {
		t.Fatalf("UID mismatch: %#v %v", obs, err)
	}
	job.RemoteUID = ""
	foreign = true
	obs, err = c.Ensure(t.Context(), job)
	if err != nil || !obs.Blocked {
		t.Fatalf("foreign ownership: %#v %v", obs, err)
	}
}
