package compile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/policy"
	"github.com/brstic/stit/internal/sandbox"
)

func TestSourceAndContent(t *testing.T) {
	res, err := Source("workshop", "production", examples.Workshop("target"))
	if err != nil {
		t.Fatalf("%v: %v", err, res.Issues)
	}
	if !strings.HasPrefix(res.Hash, "sha256:") || len(res.Hash) != 71 {
		t.Fatalf("hash %q", res.Hash)
	}
	// Formatting does not change the revision identity; content does.
	again, _ := Source("workshop", "production", append([]byte("# a comment\n\n"), examples.Workshop("target")...))
	if again.Hash != res.Hash {
		t.Fatal("a comment changed the policy hash")
	}
	changed, _ := Source("workshop", "production", []byte(strings.Replace(string(examples.Workshop("target")), "ttlSeconds: 20", "ttlSeconds: 21", 1)))
	if changed.Hash == res.Hash {
		t.Fatal("a changed TTL kept the policy hash")
	}
	if len(res.Content.Services) != 4 || len(res.Content.Workloads) != 3 {
		t.Fatalf("content: %d services %d workloads", len(res.Content.Services), len(res.Content.Workloads))
	}
	for _, s := range res.Content.Services {
		if s.Name == "shop-public" {
			t.Fatal("a public service was handed to connectors")
		}
		if s.Limits.MaxFlowsPerSession == 0 || s.Limits.ConnectTimeoutSeconds == 0 {
			t.Fatalf("defaults not applied: %+v", s)
		}
	}
	raw, _ := json.Marshal(res.Content)
	set, c, err := FromContent("workshop", "production", raw)
	if err != nil || len(set.Operations) != 10 || c.Source == "" {
		t.Fatalf("round trip: %v", err)
	}
	if _, _, err := FromContent("other", "production", raw); err == nil {
		t.Fatal("content of one tenant compiled for another")
	}
	if _, err := Source("workshop", "production", []byte("apiVersion: stit/v1\nkind: Nope\n")); err != ErrInvalid {
		t.Fatalf("invalid source: %v", err)
	}
}

func TestSandboxArtefacts(t *testing.T) {
	res, _ := Source("workshop", "production", examples.Workshop("target"))
	shop := res.Set.Workloads["shop-web"]
	p := sandbox.ForWorkload(shop)
	for _, m := range []string{"no_new_privs", "rlimits", "landlock", "seccomp", "dedicated_user", "landlock_net"} {
		found := false
		for _, r := range p.Require {
			found = found || r == m
		}
		if !found {
			t.Errorf("require lacks %s: %v", m, p.Require)
		}
	}
	if p.Limits.MemoryBytes != 512<<20 || p.User.UID != 2001 || len(p.Seccomp.Deny) < 20 {
		t.Fatalf("profile: %+v", p)
	}
	if raw, _ := json.Marshal(p); p.DenyExecutableMemory || strings.Contains(string(raw), "denyExecutableMemory") {
		t.Fatal("a runtime with a JIT must keep executable memory, and its profile must stay readable to older launchers")
	}
	strict := *shop
	strict.Spec.Sandbox.AllowJIT = false
	if !sandbox.ForWorkload(&strict).DenyExecutableMemory {
		t.Fatal("no ban on executable memory without a JIT")
	}
	for _, s := range p.Seccomp.Deny {
		if s == "memfd_create" {
			t.Fatal("memfd_create denied although the runtime needs a JIT")
		}
	}
	worker := sandbox.ForWorkload(res.Set.Workloads["report-worker"])
	hasMemfd := false
	for _, s := range worker.Seccomp.Deny {
		hasMemfd = hasMemfd || s == "memfd_create"
	}
	if !hasMemfd {
		t.Fatal("memfd_create allowed for a runtime without JIT")
	}

	unit := sandbox.SystemdUnit(shop, "/usr/sbin/php-fpm --nodaemonize", EgressTargets(res.Set, "shop-web"))
	for _, want := range []string{"User=2001", "NoNewPrivileges=yes", "ProtectSystem=strict", "MemoryMax=512M", "TasksMax=64", "CapabilityBoundingSet=\n",
		"BindReadOnlyPaths=/usr /lib -/lib64 /bin /etc/ssl /etc/ld.so.cache /srv/shop/code", "ReadWritePaths=/srv/shop/uploads /srv/shop/tmp",
		"NoExecPaths=/srv/shop/uploads /srv/shop/tmp", "IPAddressDeny=any", "IPAddressAllow=10.0.5.10\n", "IPAddressAllow=10.0.5.11\n", "WantedBy=multi-user.target", "+BPF_FRAMEWORK", "SocketBindAllow=tcp:9000", "InaccessiblePaths=-/run/docker.sock"} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit lacks %q", want)
		}
	}
	if strings.Contains(unit, "MemoryDenyWriteExecute=yes") {
		t.Error("W^X enforced for a JIT runtime")
	}
	if !strings.Contains(sandbox.SystemdUnit(res.Set.Workloads["report-worker"], "", nil), "MemoryDenyWriteExecute=yes") {
		t.Error("W^X not enforced for a runtime without JIT")
	}

	conf, err := sandbox.Journald(shop)
	if err != nil || !strings.Contains(conf, "\nSystemMaxUse=100M\n") {
		t.Errorf("journal settings: %v\n%s", err, conf)
	}
	for _, want := range []string{"LogNamespace=stit-shop-web\n", "SystemMaxUse=100M /etc/systemd/journald@stit-shop-web.conf"} {
		if !strings.Contains(unit, want) {
			t.Errorf("the log limit is not in the unit: %s", want)
		}
	}
	quiet := *shop
	quiet.Spec.Sandbox.Limits.LogMiB = 0
	if _, err := sandbox.Journald(&quiet); err == nil || strings.Contains(sandbox.SystemdUnit(&quiet, "", nil), "LogNamespace") {
		t.Error("a journal without limits.logMiB")
	}

	alone := *shop
	alone.Spec.Sandbox.Require = []string{"no_new_privs", "private_network"}
	if u := sandbox.SystemdUnit(&alone, "", nil); !strings.Contains(u, "\nPrivateNetwork=yes\n") || strings.Contains(u, "BPF_FRAMEWORK") || !strings.Contains(u, "unshare --net") {
		t.Errorf("the private network is not in the unit:\n%s", u)
	}
	if strings.Contains(unit, "PrivateNetwork") {
		t.Error("a private network nobody asked for")
	}

	if strings.Contains(unit, "setquota") {
		t.Error("a quota without limits.diskMiB")
	}
	disk := *shop
	disk.Spec.Sandbox.Limits.DiskMiB = 20
	unit = sandbox.SystemdUnit(&disk, "", nil)
	if !strings.Contains(unit, "stat -c %%m") || !strings.Contains(unit, "setquota -u 2001 0 20480 0 1280 ") || strings.Contains(unit, "PrivateTmp=yes") {
		t.Errorf("the disk limit is not in the unit:\n%s", unit)
	}
	disk.Spec.Sandbox.Limits.LogMiB = 3
	if l := sandbox.ForWorkload(&disk).Limits; l.DiskBytes != 20<<20 || l.LogBytes != 3<<20 || l.CPUPercent != disk.Spec.Sandbox.Limits.CPUPercent || l.CPUPercent == 0 {
		t.Errorf("the launcher is given %+v", l)
	}

	run := sandbox.Container{Image: "registry.example/shop", Exec: "/usr/sbin/php-fpm --nodaemonize"}
	quadlet, err := sandbox.Quadlet(shop, run)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Image=registry.example/shop@" + shop.Spec.ImageDigest + "\n", "User=2001\n", "UserNS=keep-id\n", "DropCapability=all\n", "ReadOnly=true\n",
		"Volume=/srv/shop/uploads:/srv/shop/uploads:rw,noexec,nosuid,nodev\n", "Network=pasta:--no-map-gw\n", "PublishPort=127.0.0.1:9000:9000\n",
		"--pids-limit=64\n", "MemoryMax=512M\n", "CPUQuota=200%\n", "-- /usr/sbin/php-fpm --nodaemonize\n"} {
		if !strings.Contains(quadlet, want) {
			t.Errorf("the container lacks %q", want)
		}
	}
	run.GVisor = true
	if q, err := sandbox.Quadlet(shop, run); err != nil || !strings.Contains(q, "--runtime="+sandbox.RunscPath) || strings.Contains(q, sandbox.LauncherPath) {
		t.Errorf("under gVisor: %v\n%s", err, q)
	}
	run.GVisor = false
	if q, err := sandbox.Quadlet(&alone, run); err != nil || !strings.Contains(q, "Network=none\n") || strings.Contains(q, "PublishPort") {
		t.Errorf("a container with a network of its own: %v\n%s", err, q)
	}
	if p := sandbox.ContainerProfile(&alone); len(p.Require) == 0 || p.Require[0] != "no_new_privs" || strings.Contains(strings.Join(p.Require, " "), "private_network") {
		t.Errorf("the launcher in the container is asked for %v", p.Require)
	}
	homeless := *shop
	homeless.Spec.Sandbox.User = nil
	if _, err := sandbox.Quadlet(&homeless, run); err == nil {
		t.Error("a rootless container without an account")
	}
	if _, err := sandbox.Quadlet(&disk, run); err == nil {
		t.Error("a disk limit nobody would keep")
	}
	for _, c := range []sandbox.Container{{Image: "registry.example/shop:latest", Exec: "/bin/x"}, {Image: "shop", Exec: "/bin/x"}, {Image: "registry.example/shop\nNetwork=host", Exec: "/bin/x"},
		{Image: "registry.example/shop", Exec: "php-fpm"}, {Image: "registry.example/shop", Exec: "/bin/x\nNetwork=host"}} {
		if _, err := sandbox.Quadlet(shop, c); err == nil {
			t.Errorf("accepted: %+v", c)
		}
	}

	targets := EgressTargets(res.Set, "shop-web")
	if len(targets) != 2 || targets[0].Address != "10.0.5.10" || targets[0].Port != 8443 {
		t.Fatalf("targets: %+v", targets)
	}
	nft := sandbox.Nftables(shop, targets)
	for _, want := range []string{"meta skuid != 2001 return", "169.254.0.0/16", "ip daddr 10.0.5.10 tcp dport 8443 ct state new accept", "ip daddr 10.0.5.11 tcp dport 9443", "reject with icmpx"} {
		if !strings.Contains(nft, want) {
			t.Errorf("nftables lacks %q", want)
		}
	}
	if strings.Contains(nft, "10.0.4.12") {
		t.Error("the database is reachable from the web shop")
	}
	if strings.Contains(nft, `oifname "lo" accept`) {
		t.Error("loopback is a way around the chain")
	}
	// The chain travels in the bundle to the host agents of the site.
	for _, w := range res.Content.Workloads {
		if w.Name == "shop-web" && w.Nftables != nft {
			t.Errorf("the bundle carries another chain for shop-web: %q", w.Nftables)
		}
	}
	// The Rust agent's Linux test checks this exact text with the real nft.
	golden := filepath.Join("..", "..", "testdata", "vectors", "nftables-shop-web.nft")
	if os.Getenv("STIT_UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(golden, []byte(nft), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if raw, err := os.ReadFile(golden); err != nil || string(raw) != nft {
		t.Errorf("%s is out of date (regenerate with STIT_UPDATE_GOLDEN=1): %v", golden, err)
	}
	// No account of its own, no chain: rules for root would bind the host.
	rootless := *shop
	rootless.Spec.Sandbox.User = nil
	if sandbox.Nftables(&rootless, targets) != "" {
		t.Error("a chain was rendered for a workload without its own account")
	}
	// Metadata is dropped before anything is accepted.
	if strings.Index(nft, "169.254.0.0/16") > strings.Index(nft, "ct state established") {
		t.Error("metadata rule comes after the accept rules")
	}
	np := sandbox.NetworkPolicy(shop, "shop", targets, "stit/stit-gateway")
	for _, want := range []string{"policyTypes: [Ingress, Egress]", "stit.io/workload: shop-web", "cidr: 10.0.5.10/32", "k8s-app: kube-dns", "port: 9000", "kubernetes.io/metadata.name: stit\n", "app.kubernetes.io/name: stit-gateway"} {
		if !strings.Contains(np, want) {
			t.Errorf("network policy lacks %q", want)
		}
	}
	// What the API server makes of it is checked by scripts/k8s-admission.sh.
	adm, err := sandbox.Admission([]*policy.Workload{shop}, "shop")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"failurePolicy: Fail", "validationActions: [Deny, Audit]", "kubernetes.io/metadata.name: shop",
		"'shop-web': {'image': '@" + shop.Spec.ImageDigest + "', 'uid': '2001', 'gid': '2001', 'memory': '512Mi', 'cpu': '2000m'}"} {
		if !strings.Contains(adm, want) {
			t.Errorf("admission policy lacks %q", want)
		}
	}
	if _, err := sandbox.Admission([]*policy.Workload{&rootless}, "shop"); err == nil {
		t.Error("a workload without its own account was let into the cluster")
	}
}
