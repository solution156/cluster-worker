package main

import (
	"context"
	"testing"

	core "github.com/solution156/dbaas-control-plane/workercontract"
)

type countingRuntime struct{ calls int }

func (r *countingRuntime) Ensure(_ context.Context, _ core.Job) (core.Observation, error) {
	r.calls++
	return core.Observation{UID: "fixture"}, nil
}

func TestNamespaceScopeConfigRejectsInvalid(t *testing.T) {
	for _, raw := range []string{"", " ", "tenant-a,", ",tenant-a", "tenant-a,,tenant-b", "tenant-a,tenant-a", "UPPER", "../tenant", "tenant_a"} {
		t.Run(raw, func(t *testing.T) {
			if _, err := newNamespaceScope(raw); err == nil {
				t.Fatalf("expected reject %q", raw)
			}
		})
	}
	if _, err := newNamespaceScope("tenant-a,tenant-b"); err != nil {
		t.Fatal(err)
	}
}

func TestNamespaceScopeBlocksBeforeRuntimeAndRetainsReservation(t *testing.T) {
	scope, err := newNamespaceScope("tenant-a,tenant-b")
	if err != nil {
		t.Fatal(err)
	}
	runtime := &countingRuntime{}
	for _, kind := range []string{"CREATE", "RECONCILE"} {
		got, err := ensureScoped(context.Background(), scope, runtime, core.Job{Kind: kind, Namespace: "other-project", Fence: 1})
		if err != nil || !got.Blocked || got.NoWrite || runtime.calls != 0 {
			t.Fatalf("out-of-scope %s: obs=%+v err=%v calls=%d", kind, got, err, runtime.calls)
		}
	}
	got, err := ensureScoped(context.Background(), scope, runtime, core.Job{Kind: "CREATE", Namespace: "tenant-a", Fence: 1})
	if err != nil || got.Blocked || runtime.calls != 1 || got.UID != "fixture" {
		t.Fatalf("allowed: obs=%+v err=%v calls=%d", got, err, runtime.calls)
	}
}
