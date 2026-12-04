package kubeblocks

import (
	"encoding/json"
	core "github.com/solution156/dbaas-control-plane/workercontract"
	"testing"
)

func TestInstanceCertificateBinding(t *testing.T) {
	j := core.Job{InstanceID: "40000000-0000-4000-8000-000000000001", Namespace: "tenant-a", ResourceName: "db-40000000-0000-4000-8000-000000000001"}
	var s map[string]json.RawMessage
	_ = json.Unmarshal([]byte(`{"x-dbaas-tls":"instance-v1","componentSpecs":[{"name":"postgresql"}]}`), &s)
	if !bindTLS(s, j) {
		t.Fatal("binding rejected")
	}
	if _, ok := s["x-dbaas-tls"]; ok {
		t.Fatal("product marker sent to Kubernetes")
	}
	var c []struct {
		TLS    bool
		Issuer struct {
			Name      string
			SecretRef struct{ Namespace, Name, CA, Cert, Key string }
		}
	}
	if err := json.Unmarshal(s["componentSpecs"], &c); err != nil || !c[0].TLS || c[0].Issuer.Name != "UserProvided" || c[0].Issuer.SecretRef.Name != j.ResourceName+"-tls" || c[0].Issuer.SecretRef.Namespace != j.Namespace {
		t.Fatal("wrong instance certificate")
	}
	s["x-dbaas-tls"] = json.RawMessage(`"instance-v1"`)
	if bindTLS(s, j) {
		t.Fatal("explicit issuer mixed with contract")
	}
}
