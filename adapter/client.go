// Package kubeblocks maps product operations to the apps.kubeblocks.io/v1 API.
package kubeblocks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"regexp"

	core "github.com/solution156/dbaas-control-plane/workercontract"
)

const ownerKey = "dbaas.platform/instance"
const specKey = "dbaas.platform/intent-sha256"

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

type Client struct {
	BaseURL string
	HTTP    *http.Client
	Token   func() (string, error)
}

type metadata struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace"`
	UID               string            `json:"uid,omitempty"`
	Generation        int64             `json:"generation,omitempty"`
	DeletionTimestamp *string           `json:"deletionTimestamp,omitempty"`
	Labels            map[string]string `json:"labels,omitempty"`
	Annotations       map[string]string `json:"annotations,omitempty"`
}
type resource struct {
	Version  string          `json:"apiVersion"`
	Kind     string          `json:"kind"`
	Metadata metadata        `json:"metadata"`
	Spec     json.RawMessage `json:"spec"`
	Status   *struct {
		Phase              string `json:"phase"`
		ObservedGeneration int64  `json:"observedGeneration"`
	} `json:"status,omitempty"`
}

// Ensure never patches an object found under a deterministic name. RECONCILE
// is always GET-only, including when a blocked CREATE has no recorded UID.
// A missing object is never recreated by RECONCILE. Product readiness here
// means operator-ready, not SQL readiness.
func (c Client) Ensure(ctx context.Context, j core.Job) (core.Observation, error) {
	if j.Kind != "CREATE" && j.Kind != "RECONCILE" || j.Fence > 120 {
		return core.Observation{Blocked: true}, nil
	}
	base, err := url.Parse(c.BaseURL)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil || (base.Path != "" && base.Path != "/") || base.RawQuery != "" || base.Fragment != "" || c.HTTP == nil || c.Token == nil {
		return core.Observation{}, errors.New("invalid Kubernetes client configuration")
	}
	if !dnsLabel.MatchString(j.Namespace) || !dnsLabel.MatchString(j.ResourceName) || !dnsLabel.MatchString(j.InstanceID) {
		return core.Observation{}, errors.New("invalid resource identity")
	}
	var spec map[string]json.RawMessage
	if err := json.Unmarshal(j.Spec, &spec); err != nil || len(spec) == 0 || !bindTLS(spec, j) {
		return core.Observation{Blocked: true, NoWrite: j.Kind == "CREATE" && j.Fence == 1 && j.RemoteUID == ""}, nil
	}
	spec["terminationPolicy"] = json.RawMessage(`"DoNotTerminate"`)
	body, err := json.Marshal(spec)
	if err != nil {
		return core.Observation{}, err
	}
	digest := sha256.Sum256(body)
	want := resource{Version: "apps.kubeblocks.io/v1", Kind: "Cluster", Metadata: metadata{
		Name: j.ResourceName, Namespace: j.Namespace, Labels: map[string]string{ownerKey: j.InstanceID}, Annotations: map[string]string{specKey: hex.EncodeToString(digest[:])},
	}, Spec: body}
	collection := base.JoinPath("apis", "apps.kubeblocks.io", "v1", "namespaces", j.Namespace, "clusters")
	item := collection.JoinPath(j.ResourceName)
	got, status, err := c.call(ctx, http.MethodGet, item, nil)
	if err != nil {
		return core.Observation{}, err
	}
	switch status {
	case http.StatusOK:
		observation := observe(want, got, j.RemoteUID)
		// An unknown-UID reconciliation may not anchor identity from an
		// object that failed any observation check. Record propagates a
		// nonempty UID to both operation and placement, even when blocked.
		if j.Kind == "RECONCILE" && j.RemoteUID == "" && observation.Blocked {
			observation.UID = ""
		}
		return observation, nil
	case http.StatusNotFound:
		if j.RemoteUID != "" || j.Kind == "RECONCILE" {
			return core.Observation{Blocked: true}, nil
		}
	default:
		return core.Observation{}, fmt.Errorf("Kubernetes read status %d", status)
	}
	payload, err := json.Marshal(want)
	if err != nil {
		return core.Observation{}, err
	}
	got, status, err = c.call(ctx, http.MethodPost, collection, payload)
	if err != nil {
		return core.Observation{}, err
	}
	switch status {
	case http.StatusCreated, http.StatusOK:
		return observe(want, got, j.RemoteUID), nil
	case http.StatusUnprocessableEntity, http.StatusBadRequest:
		return core.Observation{Blocked: true}, nil
	case http.StatusConflict:
		got, status, err = c.call(ctx, http.MethodGet, item, nil)
		if err != nil {
			return core.Observation{}, err
		}
		if status == http.StatusOK {
			return observe(want, got, j.RemoteUID), nil
		}
	}
	return core.Observation{}, fmt.Errorf("Kubernetes create/reconcile status %d", status)
}

func observe(want, got resource, previousUID string) core.Observation {
	m := got.Metadata
	if m.Name != want.Metadata.Name || m.Namespace != want.Metadata.Namespace || m.Labels[ownerKey] != want.Metadata.Labels[ownerKey] || m.Annotations[specKey] != want.Metadata.Annotations[specKey] || m.UID == "" || m.DeletionTimestamp != nil || (previousUID != "" && m.UID != previousUID) {
		return core.Observation{Blocked: true}
	}
	if got.Version != want.Version || got.Kind != want.Kind || !preservesSpec(want.Spec, got.Spec) {
		return core.Observation{UID: m.UID, Blocked: true}
	}
	o := core.Observation{UID: m.UID, Generation: m.Generation}
	if got.Status != nil {
		o.ObservedGeneration = got.Status.ObservedGeneration
		o.Ready = m.Generation > 0 && o.ObservedGeneration == m.Generation && got.Status.Phase == "Running"
	}
	return o
}

// Allow defaulted object fields, but do not trust the intent annotation alone.
// The approved catalog must use the API server's canonical quantity notation.
func preservesSpec(desired, observed json.RawMessage) bool {
	decode := func(b []byte) (any, error) {
		var v any
		d := json.NewDecoder(bytes.NewReader(b))
		d.UseNumber()
		err := d.Decode(&v)
		return v, err
	}
	want, e1 := decode(desired)
	got, e2 := decode(observed)
	return e1 == nil && e2 == nil && includes(want, got)
}

func includes(want, got any) bool {
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			return false
		}
		for k, v := range w {
			actual, found := g[k]
			if !found || !includes(v, actual) {
				return false
			}
		}
		return true
	case []any:
		g, ok := got.([]any)
		if !ok || len(w) != len(g) {
			return false
		}
		for i := range w {
			if !includes(w[i], g[i]) {
				return false
			}
		}
		return true
	default:
		return reflect.DeepEqual(want, got)
	}
}

func (c Client) call(ctx context.Context, method string, u *url.URL, body []byte) (out resource, status int, err error) {
	token, err := c.Token()
	if err != nil || token == "" {
		return out, 0, errors.New("Kubernetes credentials unavailable")
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return out, 0, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := *c.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return out, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated {
		const max = 2 << 20
		reply, e := io.ReadAll(io.LimitReader(resp.Body, max+1))
		if e != nil || len(reply) > max || json.Unmarshal(reply, &out) != nil {
			return out, resp.StatusCode, errors.New("invalid Kubernetes response")
		}
	}
	return out, resp.StatusCode, nil
}
