// Experimental lab fixture: not the production worker entrypoint.
// See README.md for unresolved credential and certificate-rotation gates.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	core "github.com/solution156/dbaas-control-plane/workercontract"

	kubeblocks "dbaas.local/cluster-worker/adapter"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		slog.Error("worker stopped", "reason", err.Error())
		os.Exit(1)
	}
}
func run(ctx context.Context) error {
	initCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	store, closeDB, err := core.Open(initCtx)
	if err != nil {
		return err
	}
	defer closeDB()
	cluster, endpoint := os.Getenv("DBAAS_CLUSTER_ID"), os.Getenv("DBAAS_KUBE_URL")
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || !core.ValidID(cluster) {
		return errors.New("invalid cluster configuration")
	}
	tokenFile, caFile := os.Getenv("DBAAS_KUBE_TOKEN_FILE"), os.Getenv("DBAAS_KUBE_CA_FILE")
	if tokenFile == "" || caFile == "" {
		return errors.New("worker requires an API token file and Kubernetes CA")
	}
	client, err := core.TLSClient(caFile)
	if err != nil {
		return errors.New("Kubernetes trust configuration unavailable")
	}
	token := func() (string, error) { return core.ReadValue(tokenFile) }
	clusterRuntime := kubeblocks.Client{BaseURL: endpoint, HTTP: client, Token: token}
	runtime := kubeblocks.CertificateGatedRuntime{Certificates: kubeblocks.CertificateClient{BaseURL: endpoint, HTTP: client, Token: token, IssuerName: "tenant-lab-ca", ClusterDomain: "cluster.local"}, Runtime: clusterRuntime}

	for ctx.Err() == nil {
		call, finish := context.WithTimeout(ctx, 4*time.Second)
		job, err := store.Claim(call, cluster, 45*time.Second)
		finish()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			if !errors.Is(err, core.ErrNotFound) {
				slog.Warn("claim unavailable")
			}
			select {
			case <-ctx.Done():
			case <-time.After(2 * time.Second):
			}
			continue
		}
		apply, finish := context.WithTimeout(ctx, 25*time.Second)
		obs, err := runtime.Ensure(apply, job)
		finish()
		if ctx.Err() != nil {
			break
		}
		if err != nil {
			slog.Warn("runtime temporarily unavailable", "operation", job.ID)
			obs = core.Observation{}
		}
		record, finish := context.WithTimeout(ctx, 5*time.Second)
		err = store.Record(record, job, obs)
		finish()
		if err != nil && !errors.Is(err, core.ErrLeaseLost) {
			slog.Warn("could not record observation", "operation", job.ID)
		}
	}
	return nil
}
