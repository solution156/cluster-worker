package kubeblocks

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	core "github.com/solution156/dbaas-control-plane/workercontract"
)

type fixtureCertificateGate struct {
	calls       int
	observation CertificateObservation
	err         error
}

func (f *fixtureCertificateGate) EnsureCertificate(context.Context, core.Job) (CertificateObservation, error) {
	f.calls++
	return f.observation, f.err
}

type fixtureClusterGate struct {
	calls       int
	observation core.Observation
	err         error
}

func (f *fixtureClusterGate) Ensure(context.Context, core.Job) (core.Observation, error) {
	f.calls++
	return f.observation, f.err
}
func TestGatedRuntimeWaitsForCertificateBeforeCluster(t *testing.T) {
	cert := &fixtureCertificateGate{}
	cluster := &fixtureClusterGate{observation: core.Observation{UID: "uid", Generation: 1, ObservedGeneration: 1, Ready: true}}
	rt := CertificateGatedRuntime{Certificates: cert, Runtime: cluster}
	j := certificateJob()
	o, e := rt.Ensure(context.Background(), j)
	if e != nil || o.Ready || o.Blocked || cluster.calls != 0 || cert.calls != 1 {
		t.Fatalf("pending: %+v %v", o, e)
	}
	cert.observation.Ready = true
	o, e = rt.Ensure(context.Background(), j)
	if e != nil || !o.Ready || o.UID != "uid" || cluster.calls != 1 {
		t.Fatalf("ready: %+v %v", o, e)
	}
}
func TestGatedRuntimeFailsClosedOnCertificateDriftOrError(t *testing.T) {
	cert := &fixtureCertificateGate{observation: CertificateObservation{Blocked: true}}
	cluster := &fixtureClusterGate{}
	rt := CertificateGatedRuntime{Certificates: cert, Runtime: cluster}
	j := certificateJob()
	o, e := rt.Ensure(context.Background(), j)
	if e != nil || !o.Blocked || o.NoWrite || cluster.calls != 0 {
		t.Fatalf("drift: %+v %v", o, e)
	}
	cert.observation = CertificateObservation{}
	cert.err = errors.New("fixture failure")
	_, e = rt.Ensure(context.Background(), j)
	if e == nil || cluster.calls != 0 {
		t.Fatal("certificate failure must not reach runtime")
	}
}
func TestGatedRuntimeKeepsLegacyAndRejectsUnknownMarker(t *testing.T) {
	cert := &fixtureCertificateGate{}
	cluster := &fixtureClusterGate{}
	rt := CertificateGatedRuntime{Certificates: cert, Runtime: cluster}
	j := certificateJob()
	j.Spec = json.RawMessage(`{"clusterDef":"postgresql"}`)
	if _, e := rt.Ensure(context.Background(), j); e != nil || cluster.calls != 1 || cert.calls != 0 {
		t.Fatalf("legacy err=%v", e)
	}
	j.Spec = json.RawMessage(`{"x-dbaas-tls":"other"}`)
	if _, e := rt.Ensure(context.Background(), j); e == nil || cluster.calls != 1 {
		t.Fatal("unknown TLS marker accepted")
	}
	j.Spec = json.RawMessage(`{`)
	if _, e := rt.Ensure(context.Background(), j); e == nil || cluster.calls != 1 {
		t.Fatal("invalid spec accepted")
	}
}
func TestGatedRuntimeRequiresBothAdapters(t *testing.T) {
	j := certificateJob()
	if _, err := (CertificateGatedRuntime{}).Ensure(context.Background(), j); err == nil {
		t.Fatal("missing adapters accepted")
	}
}
