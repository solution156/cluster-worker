package kubeblocks

import (
	"context"
	"encoding/json"
	"errors"

	core "github.com/solution156/dbaas-control-plane/workercontract"
)

// CertificateGatedRuntime coordinates local certificate and Cluster adapters.
// It is deliberately not wired to the production worker: automatic renewal
// still needs proof invalidation and credential integration before deployment.
type CertificateGatedRuntime struct {
	Certificates interface {
		EnsureCertificate(context.Context, core.Job) (CertificateObservation, error)
	}
	Runtime interface {
		Ensure(context.Context, core.Job) (core.Observation, error)
	}
}

func (c CertificateGatedRuntime) Ensure(ctx context.Context, j core.Job) (core.Observation, error) {
	if c.Certificates == nil || c.Runtime == nil {
		return core.Observation{}, errors.New("certificate runtime not configured")
	}
	var spec map[string]json.RawMessage
	if json.Unmarshal(j.Spec, &spec) != nil || spec == nil {
		return core.Observation{}, errors.New("invalid runtime spec")
	}
	marker, hasTLS := spec["x-dbaas-tls"]
	if !hasTLS {
		return c.Runtime.Ensure(ctx, j)
	}
	var mode string
	if json.Unmarshal(marker, &mode) != nil || mode != "instance-v1" {
		return core.Observation{}, errors.New("unsupported TLS mode")
	}
	cert, err := c.Certificates.EnsureCertificate(ctx, j)
	if err != nil {
		return core.Observation{}, err
	}
	if cert.Blocked {
		return core.Observation{Blocked: true}, nil
	}
	if !cert.Ready {
		return core.Observation{}, nil
	}
	return c.Runtime.Ensure(ctx, j)
}
