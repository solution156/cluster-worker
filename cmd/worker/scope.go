package main

import (
	"context"
	"errors"
	"regexp"
	"strings"

	core "github.com/solution156/dbaas-control-plane/workercontract"
)

var namespaceName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

type namespaceScope map[string]struct{}

// Explicit namespace scope is an additional execution boundary, not a
// substitute for namespace-scoped Kubernetes RBAC or API authorization.
func newNamespaceScope(raw string) (namespaceScope, error) {
	if raw == "" {
		return nil, errors.New("worker namespace scope is required")
	}
	out := make(namespaceScope)
	for _, name := range strings.Split(raw, ",") {
		if len(name) > 63 || !namespaceName.MatchString(name) {
			return nil, errors.New("invalid worker namespace scope")
		}
		if _, exists := out[name]; exists {
			return nil, errors.New("duplicate worker namespace scope")
		}
		out[name] = struct{}{}
	}
	return out, nil
}

type jobRuntime interface {
	Ensure(context.Context, core.Job) (core.Observation, error)
}

// A denied job never invokes the runtime. NoWrite stays false because an
// earlier lease may already have produced an external resource: reservation
// release requires independent proof, not merely this local denial.
func ensureScoped(ctx context.Context, scope namespaceScope, runtime jobRuntime, job core.Job) (core.Observation, error) {
	if _, allowed := scope[job.Namespace]; !allowed {
		return core.Observation{Blocked: true}, nil
	}
	return runtime.Ensure(ctx, job)
}
