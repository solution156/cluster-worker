package kubeblocks

// Local candidate only: this adapter is not yet wired into the worker loop.
// A Ready certificate is not a SQL/TLS connection proof. Credential issuance,
// trust distribution and proof invalidation must be integrated before use.
import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	core "github.com/solution156/dbaas-control-plane/workercontract"
)

var certificateUUID = regexp.MustCompile(`^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)

type CertificateClient struct {
	BaseURL       string
	HTTP          *http.Client
	Token         func() (string, error)
	IssuerName    string
	ClusterDomain string
}
type CertificateObservation struct {
	Ready   bool
	Blocked bool
}
type certificateResource struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name              string            `json:"name"`
		Namespace         string            `json:"namespace"`
		UID               string            `json:"uid,omitempty"`
		Generation        int64             `json:"generation,omitempty"`
		DeletionTimestamp *string           `json:"deletionTimestamp,omitempty"`
		Labels            map[string]string `json:"labels"`
		OwnerReferences   []json.RawMessage `json:"ownerReferences,omitempty"`
	} `json:"metadata"`
	Spec   json.RawMessage `json:"spec"`
	Status *struct {
		Conditions []struct {
			Type               string `json:"type"`
			Status             string `json:"status"`
			ObservedGeneration int64  `json:"observedGeneration"`
		} `json:"conditions"`
	} `json:"status,omitempty"`
}

func certificateIntent(j core.Job, issuer, domain string) (certificateResource, error) {
	var out certificateResource
	if !certificateUUID.MatchString(j.InstanceID) || j.ResourceName != "db-"+j.InstanceID || !dnsLabel.MatchString(j.Namespace) || !dnsLabel.MatchString(issuer) || len(domain) > 253 || domain == "" {
		return out, errors.New("invalid certificate identity")
	}
	for _, part := range strings.Split(domain, ".") {
		if !dnsLabel.MatchString(part) || len(part) > 63 {
			return out, errors.New("invalid cluster domain")
		}
	}
	if len(j.Namespace) > 63 || len(issuer) > 63 || (j.Kind != "CREATE" && j.Kind != "RECONCILE") || j.Fence > 120 || j.Kind == "RECONCILE" && j.RemoteUID == "" {
		return out, errors.New("invalid certificate job")
	}
	var spec struct {
		TLS string `json:"x-dbaas-tls"`
	}
	if json.Unmarshal(j.Spec, &spec) != nil || spec.TLS != "instance-v1" {
		return out, errors.New("certificate not enabled for job")
	}
	name := j.ResourceName + "-tls"
	host := j.ResourceName + "-postgresql-postgresql." + j.Namespace + ".svc." + domain
	if len(host) > 253 || len(j.ResourceName+"-postgresql-postgresql") > 63 {
		return out, errors.New("invalid certificate hostname")
	}
	body := map[string]any{"secretName": name, "dnsNames": []string{host}, "isCA": false, "issuerRef": map[string]string{"name": issuer, "kind": "Issuer", "group": "cert-manager.io"}, "usages": []string{"digital signature", "key encipherment", "server auth"}, "privateKey": map[string]string{"rotationPolicy": "Always"}}
	out.APIVersion = "cert-manager.io/v1"
	out.Kind = "Certificate"
	out.Metadata.Name = name
	out.Metadata.Namespace = j.Namespace
	out.Metadata.Labels = map[string]string{ownerKey: j.InstanceID}
	var err error
	out.Spec, err = json.Marshal(body)
	return out, err
}

// EnsureCertificate never reads Secret contents and never updates existing
// objects. GET-first and conflict readback support retries without overwriting.
func (c CertificateClient) EnsureCertificate(ctx context.Context, j core.Job) (CertificateObservation, error) {
	var out CertificateObservation
	want, err := certificateIntent(j, c.IssuerName, c.ClusterDomain)
	if err != nil {
		return out, err
	}
	base, err := url.Parse(c.BaseURL)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil || (base.Path != "" && base.Path != "/") || base.RawQuery != "" || base.Fragment != "" || c.HTTP == nil || c.Token == nil {
		return out, errors.New("invalid certificate API configuration")
	}
	collection := base.JoinPath("apis", "cert-manager.io", "v1", "namespaces", j.Namespace, "certificates")
	item := collection.JoinPath(want.Metadata.Name)
	got, status, err := c.callCertificate(ctx, http.MethodGet, item, nil)
	if err != nil {
		return out, err
	}
	if status == http.StatusOK {
		return checkCertificate(want, got), nil
	}
	if status != http.StatusNotFound {
		return out, fmt.Errorf("certificate read status %d", status)
	}
	if j.Kind == "RECONCILE" {
		out.Blocked = true
		return out, nil
	}
	body, err := json.Marshal(want)
	if err != nil {
		return out, err
	}
	got, status, err = c.callCertificate(ctx, http.MethodPost, collection, body)
	if err != nil {
		return out, err
	}
	if status == http.StatusConflict {
		got, status, err = c.callCertificate(ctx, http.MethodGet, item, nil)
		if err != nil {
			return out, err
		}
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return out, fmt.Errorf("certificate create/read status %d", status)
	}
	return checkCertificate(want, got), nil
}
func checkCertificate(want, got certificateResource) CertificateObservation {
	m := got.Metadata
	if got.APIVersion != want.APIVersion || got.Kind != want.Kind || m.Name != want.Metadata.Name || m.Namespace != want.Metadata.Namespace || m.UID == "" || m.Generation < 1 || m.DeletionTimestamp != nil || len(m.OwnerReferences) > 0 || m.Labels[ownerKey] != want.Metadata.Labels[ownerKey] || !preservesSpec(want.Spec, got.Spec) || !certificateNamesScoped(got.Spec) {
		return CertificateObservation{Blocked: true}
	}
	if got.Status == nil {
		return CertificateObservation{}
	}
	ready := false
	count := 0
	for _, condition := range got.Status.Conditions {
		if condition.Type == "Ready" {
			count++
			ready = condition.Status == "True" && condition.ObservedGeneration == m.Generation
		}
	}
	return CertificateObservation{Ready: count == 1 && ready}
}

// Additional identity fields could authorize other names even when dnsNames
// matches. They are not part of this service's requested identity.
func certificateNamesScoped(raw json.RawMessage) bool {
	var spec map[string]json.RawMessage
	if json.Unmarshal(raw, &spec) != nil {
		return false
	}
	for _, name := range []string{"commonName", "subject", "literalSubject", "uris", "ipAddresses", "emailAddresses", "otherNames", "nameConstraints"} {
		if _, exists := spec[name]; exists {
			return false
		}
	}
	return true
}
func (c CertificateClient) callCertificate(ctx context.Context, method string, target *url.URL, body []byte) (certificateResource, int, error) {
	var out certificateResource
	token, err := c.Token()
	if err != nil || token == "" {
		return out, 0, errors.New("certificate API credential unavailable")
	}
	req, err := http.NewRequestWithContext(ctx, method, target.String(), bytes.NewReader(body))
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
	response, err := client.Do(req)
	if err != nil {
		return out, 0, errors.New("certificate API unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusOK || response.StatusCode == http.StatusCreated {
		const max = 2 << 20
		b, e := io.ReadAll(io.LimitReader(response.Body, max+1))
		if e != nil || len(b) > max || json.Unmarshal(b, &out) != nil {
			return out, response.StatusCode, errors.New("invalid certificate API response")
		}
	}
	return out, response.StatusCode, nil
}
