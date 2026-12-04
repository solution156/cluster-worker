package kubeblocks

import (
	"encoding/json"
	core "github.com/solution156/dbaas-control-plane/workercontract"
)

// Product-only catalog marker. Preserve legacy spec bytes unless the approved revision opts in.
// The external PKI owner provisions this instance's key; the worker never reads or copies Secrets.
func bindTLS(spec map[string]json.RawMessage, j core.Job) bool {
	raw, ok := spec["x-dbaas-tls"]
	if !ok {
		return true
	}
	var mode string
	var c []map[string]json.RawMessage
	if json.Unmarshal(raw, &mode) != nil || mode != "instance-v1" || !core.ValidID(j.InstanceID) || j.ResourceName != "db-"+j.InstanceID || !dnsLabel.MatchString(j.Namespace) || json.Unmarshal(spec["componentSpecs"], &c) != nil || len(c) != 1 || c[0] == nil {
		return false
	}
	var name string
	if json.Unmarshal(c[0]["name"], &name) != nil || name != "postgresql" || c[0]["issuer"] != nil || c[0]["tls"] != nil {
		return false
	}
	issuer := map[string]any{"name": "UserProvided", "secretRef": map[string]string{"name": j.ResourceName + "-tls", "namespace": j.Namespace, "ca": "ca.crt", "cert": "tls.crt", "key": "tls.key"}}
	c[0]["tls"] = json.RawMessage("true")
	c[0]["issuer"], _ = json.Marshal(issuer)
	spec["componentSpecs"], _ = json.Marshal(c)
	delete(spec, "x-dbaas-tls")
	return true
}
