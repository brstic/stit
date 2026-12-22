// Command stit-podsigner gives the pods of a Kubernetes cluster the
// certificates of their workloads. The kubelet makes the key and asks
// (PodCertificateRequest, Kubernetes 1.37); this program signs when the
// signed policy knows the workload, the pod runs the approved image and the
// workload was not revoked after the pod was made.
//
//	stit-podsigner --config /etc/stit/podsigner.yaml
//
// The configuration file is documented in deploy/config/podsigner.yaml.
package main

import (
	"fmt"
	"os"

	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/run"
)

func main() {
	os.Exit(run.Main(run.MainOptions{Name: "stit-podsigner", Summary: "certificates for the workloads of a Kubernetes cluster"}, os.Args[1:], os.Stderr, start))
}

func start(c *run.Cmd) error {
	var cfg config.PodSigner
	if err := c.Load(&cfg); err != nil {
		return err
	}
	if len(c.Args) > 0 {
		return fmt.Errorf("unexpected arguments %q", c.Args)
	}
	if c.Check {
		return cfg.Validate()
	}
	return run.PodSigner(c.Ctx, &cfg, c.Log)
}
