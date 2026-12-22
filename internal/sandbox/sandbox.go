// Package sandbox turns the containment declared for a workload into concrete
// artefacts: the profile consumed by the stit-sandbox launcher, a systemd
// unit drop-in for hosts managed by systemd, nftables egress rules and a
// Kubernetes NetworkPolicy. All of them are generated from the same
// declaration so they cannot drift apart.
package sandbox

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/brstic/stit/internal/policy"
)

// Profile is the launcher input (contracts §7.1).
type Profile struct {
	Workload string   `json:"workload"`
	Profile  string   `json:"profile"`
	Require  []string `json:"require"`
	User     *User    `json:"user,omitempty"`
	FS       FS       `json:"fs"`
	Net      Net      `json:"net"`
	Limits   Limits   `json:"limits"`
	Seccomp  Seccomp  `json:"seccomp"`
	Env      Env      `json:"env"`
	// DenyExecutableMemory is left out when it is off, so that a launcher
	// that does not know it still takes the profile of a workload with a JIT.
	DenyExecutableMemory bool `json:"denyExecutableMemory,omitempty"`
}

type User struct {
	UID int `json:"uid"`
	GID int `json:"gid"`
}

type FS struct {
	ReadOnly  []string `json:"readOnly"`
	ReadWrite []string `json:"readWrite"`
	Execute   []string `json:"execute"`
}

type Net struct {
	ConnectTCPPorts []int `json:"connectTcpPorts"`
	BindTCPPorts    []int `json:"bindTcpPorts"`
}

type Limits struct {
	MemoryBytes  int64 `json:"memoryBytes"`
	MaxProcesses int   `json:"maxProcesses"`
	MaxOpenFiles int   `json:"maxOpenFiles"`
	MaxFileBytes int64 `json:"maxFileBytes"`
	// The launcher keeps these outside the process: a control group, the
	// quota of the account (or the disk of a machine of its own) and a log
	// file it writes itself. What it cannot keep it reports.
	CPUPercent int   `json:"cpuPercent,omitempty"`
	DiskBytes  int64 `json:"diskBytes,omitempty"`
	LogBytes   int64 `json:"logBytes,omitempty"`
}

type Seccomp struct {
	Deny []string `json:"deny"`
}

type Env struct {
	Allow []string          `json:"allow"`
	Set   map[string]string `json:"set"`
}

// BaselineDeny is refused for every workload: system calls an application
// never needs and that are the usual first step out of a process.
var BaselineDeny = []string{
	"ptrace", "process_vm_readv", "process_vm_writev", "mount", "umount2", "pivot_root", "chroot",
	"setns", "unshare", "bpf", "perf_event_open", "kexec_load", "kexec_file_load", "init_module",
	"finit_module", "delete_module", "reboot", "swapon", "swapoff", "open_by_handle_at", "userfaultfd",
	"keyctl", "add_key", "request_key", "acct", "settimeofday", "clock_settime", "iopl", "ioperm",
}

func emptyIfNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// ForWorkload builds the launcher profile of a workload.
func ForWorkload(w *policy.Workload) Profile {
	sb := w.Spec.Sandbox
	require := sb.Require
	if len(require) == 0 {
		require = policy.DefaultRequire(w.Spec.Profile)
	}
	if sb.User != nil && !contains(require, "dedicated_user") {
		require = append(append([]string{}, require...), "dedicated_user")
	}
	if (len(sb.ConnectTCP) > 0 || len(sb.BindTCP) > 0) && contains(require, "landlock") && !contains(require, "landlock_net") {
		require = append(append([]string{}, require...), "landlock_net")
	}
	deny := append([]string{}, BaselineDeny...)
	for _, s := range sb.DenySyscall {
		if !contains(deny, s) {
			deny = append(deny, s)
		}
	}
	if !sb.AllowJIT {
		// Without a JIT there is no reason to create anonymous executable
		// files either.
		if !contains(deny, "memfd_create") {
			deny = append(deny, "memfd_create")
		}
	}
	sort.Strings(deny)
	// Daemons and shells do not start without it, and it holds nothing.
	writable := append([]string{}, sb.ReadWrite...)
	if !contains(writable, "/dev/null") {
		writable = append(writable, "/dev/null")
	}
	p := Profile{
		Workload: w.Metadata.Name, Profile: w.Spec.Profile, Require: require,
		FS:  FS{ReadOnly: emptyIfNil(sb.ReadOnly), ReadWrite: writable, Execute: emptyIfNil(sb.Execute)},
		Net: Net{ConnectTCPPorts: emptyIfNil(sb.ConnectTCP), BindTCPPorts: emptyIfNil(sb.BindTCP)},
		Limits: Limits{
			MemoryBytes: int64(sb.Limits.MemoryMiB) << 20, MaxProcesses: sb.Limits.MaxProcesses,
			MaxOpenFiles: sb.Limits.MaxOpenFiles, MaxFileBytes: int64(sb.Limits.MaxFileMiB) << 20,
			CPUPercent: sb.Limits.CPUPercent, DiskBytes: int64(sb.Limits.DiskMiB) << 20, LogBytes: int64(sb.Limits.LogMiB) << 20,
		},
		Seccomp: Seccomp{Deny: deny},
		Env:     Env{Allow: emptyIfNil(sb.EnvAllow), Set: map[string]string{}},

		DenyExecutableMemory: !sb.AllowJIT,
	}
	if p.Limits.MaxOpenFiles == 0 {
		p.Limits.MaxOpenFiles = 1024
	}
	if sb.User != nil {
		p.User = &User{UID: sb.User.UID, GID: sb.User.GID}
	}
	return p
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// SystemdUnit renders a unit that applies the same containment through
// systemd: a dedicated account, a read-only view of the system, explicit
// writable directories, resource control through cgroups v2 and a system call
// filter. execStart is the command the unit runs; without one the result is a
// drop-in for a unit that has its own. targets are the destinations the
// egress policy allows: systemd filters by address only, so their ports are
// left to the nftables chain.
func SystemdUnit(w *policy.Workload, execStart string, targets []EgressTarget) string {
	sb := w.Spec.Sandbox
	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	line("# Generated by STIT for workload %s (profile %s, image %s).", w.Metadata.Name, w.Spec.Profile, w.Spec.ImageDigest)
	line("# Do not edit: regenerate from the Workload document instead.")
	line("[Unit]")
	line("Description=STIT contained workload %s", w.Metadata.Name)
	line("")
	line("[Service]")
	if w.PrivateNetwork() {
		// systemd goes on without a network namespace where the kernel or a
		// container denies it one.
		line("ExecStartPre=+/usr/bin/unshare --net /bin/true")
	} else if w.Spec.Profile != "compatible" {
		// Such a systemd (Ubuntu 24.04 has one) accepts SocketBindDeny= and
		// does nothing with it. A profile that is not in force must not look
		// as if it were.
		line("ExecStartPre=+/bin/sh -c 'systemctl --version | grep -q +BPF_FRAMEWORK || { echo \"this systemd cannot restrict ports: use the stit-sandbox launcher for this workload\" >&2; exit 78; }'")
	}
	disk := int64(sb.Limits.DiskMiB)
	if disk > 0 && sb.User != nil && len(sb.ReadWrite) > 0 {
		// The account is the application's own, so its quota is the
		// application's. A file system without quotas would accept
		// everything; then the unit does not start. The command looks from
		// the host's mount namespace: in the unit's own, every directory
		// is a mount point by itself and no quota tool knows it.
		line("ExecStartPre=+/usr/bin/nsenter -t 1 -m /bin/sh -c 'for d in %s; do m=$$(stat -c %%%%m \"$$d\") && setquota -u %d 0 %d 0 %d \"$$m\" && quotaon -pu \"$$m\" | grep -q \"is on\" || { echo \"no user quota on the file system of $$d: limits.diskMiB would not be in force\" >&2; exit 78; }; done'",
			strings.Join(sb.ReadWrite, " "), sb.User.UID, disk<<10, max(disk*64, 1024))
	}
	if sb.Limits.LogMiB > 0 {
		// The limit is a setting of the journal, not of the unit: without
		// its file the journal of the application would grow as it likes.
		line("ExecStartPre=+/bin/sh -c 'grep -qsx SystemMaxUse=%dM /etc/systemd/journald@%s.conf || { echo \"the journal of this workload has no limit: install the output of stit policy unit --journal\" >&2; exit 78; }'",
			sb.Limits.LogMiB, LogNamespace(w))
	}
	if execStart != "" {
		line("ExecStart=%s", execStart)
	}
	if sb.User != nil {
		line("# systemd starts nothing for an account that does not exist, also by number.")
		line("User=%d", sb.User.UID)
		line("Group=%d", sb.User.GID)
	} else {
		line("DynamicUser=yes")
	}
	line("NoNewPrivileges=yes")
	line("CapabilityBoundingSet=")
	line("AmbientCapabilities=")
	line("ProtectSystem=strict")
	line("ProtectHome=yes")
	if disk > 0 {
		line("# In memory, and counted there: a private /tmp on disk would be outside the quota.")
		line("TemporaryFileSystem=/tmp:mode=1777,size=%dM /var/tmp:mode=1777,size=%dM", min(disk, 64), min(disk, 64))
	} else {
		line("PrivateTmp=yes")
	}
	line("PrivateDevices=yes")
	if w.PrivateNetwork() {
		line("# Loopback only; reached over Unix sockets in the writable directories.")
		line("PrivateNetwork=yes")
	}
	line("ProtectKernelTunables=yes")
	line("ProtectKernelModules=yes")
	line("ProtectKernelLogs=yes")
	line("ProtectControlGroups=yes")
	line("ProtectClock=yes")
	line("ProtectHostname=yes")
	line("ProtectProc=invisible")
	line("ProcSubset=pid")
	line("RestrictNamespaces=yes")
	line("RestrictSUIDSGID=yes")
	line("RestrictRealtime=yes")
	line("LockPersonality=yes")
	line("RemoveIPC=yes")
	line("UMask=0077")
	line("RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX")
	if !sb.AllowJIT {
		line("MemoryDenyWriteExecute=yes")
	} else {
		line("# MemoryDenyWriteExecute is off: this runtime compiles code at run time.")
	}
	line("SystemCallArchitectures=native")
	line("SystemCallFilter=@system-service")
	line("SystemCallFilter=~@privileged @mount @debug @module @reboot @swap @raw-io @cpu-emulation @obsolete")
	if len(sb.DenySyscall) > 0 {
		line("SystemCallFilter=~%s", strings.Join(sb.DenySyscall, " "))
	}
	line("SystemCallErrorNumber=EPERM")
	// Nothing outside the declared paths is reachable; code is read-only.
	line("TemporaryFileSystem=/srv:ro /opt:ro /home:ro /root:ro /mnt:ro /media:ro")
	if len(sb.ReadOnly) > 0 {
		ro := slices.Clone(sb.ReadOnly)
		if i := slices.Index(ro, "/lib64"); i >= 0 {
			// Only x86-64 has it, and one policy serves machines of both kinds.
			ro[i] = "-/lib64"
		}
		line("BindReadOnlyPaths=%s", strings.Join(ro, " "))
	}
	if len(sb.ReadWrite) > 0 {
		line("BindPaths=%s", strings.Join(sb.ReadWrite, " "))
		line("ReadWritePaths=%s", strings.Join(sb.ReadWrite, " "))
	}
	if len(sb.ReadWrite) > 0 {
		line("NoExecPaths=%s", strings.Join(sb.ReadWrite, " "))
	}
	if len(sb.Execute) > 0 {
		line("ExecPaths=%s", strings.Join(sb.Execute, " "))
	}
	line("InaccessiblePaths=-/run/docker.sock -/var/run/docker.sock -/run/containerd -/run/stit -/var/lib/stit -/etc/stit")
	l := sb.Limits
	line("MemoryMax=%dM", l.MemoryMiB)
	line("MemorySwapMax=0")
	line("TasksMax=%d", l.MaxProcesses)
	if l.CPUPercent > 0 {
		line("CPUQuota=%d%%", l.CPUPercent)
	}
	if l.MaxOpenFiles > 0 {
		line("LimitNOFILE=%d", l.MaxOpenFiles)
	}
	if l.MaxFileMiB > 0 {
		line("LimitFSIZE=%dM", l.MaxFileMiB)
	}
	line("LimitCORE=0")
	if l.LogMiB > 0 {
		line("# A journal of its own: journalctl --namespace=%s", LogNamespace(w))
		line("LogNamespace=%s", LogNamespace(w))
		line("LogRateLimitIntervalSec=30s")
		line("LogRateLimitBurst=2000")
	}
	// The starting state of the network is refusal. Loopback stays open for
	// the local intermediary; beyond it only the egress policy's targets.
	line("IPAddressDeny=any")
	line("IPAddressAllow=localhost")
	for _, t := range targets {
		line("IPAddressAllow=%s", t.Address)
	}
	if len(sb.BindTCP) > 0 {
		ports := make([]string, len(sb.BindTCP))
		for i, p := range sb.BindTCP {
			ports[i] = fmt.Sprintf("tcp:%d", p)
		}
		line("SocketBindDeny=any")
		line("SocketBindAllow=%s", strings.Join(ports, " "))
	} else {
		line("SocketBindDeny=any")
	}
	if execStart != "" {
		line("")
		line("[Install]")
		line("WantedBy=multi-user.target")
	}
	return b.String()
}

// LogNamespace names the journal the workload writes to.
func LogNamespace(w *policy.Workload) string { return "stit-" + w.Metadata.Name }

// Journald renders the settings of that journal, for
// /etc/systemd/journald@<LogNamespace>.conf. An application that floods it
// loses its own oldest entries; the journal of the host and those of other
// applications stay as they are.
func Journald(w *policy.Workload) (string, error) {
	n := w.Spec.Sandbox.Limits.LogMiB
	if n <= 0 {
		return "", fmt.Errorf("workload %s has no limits.logMiB", w.Metadata.Name)
	}
	return fmt.Sprintf("# Generated by STIT for workload %s.\n[Journal]\nStorage=persistent\nSystemMaxUse=%dM\nRuntimeMaxUse=%dM\nForwardToSyslog=no\nForwardToWall=no\n", w.Metadata.Name, n, n), nil
}

// EgressTarget is one resolved destination a workload may connect to.
type EgressTarget struct {
	Comment string
	Address string // IP literal
	Port    int
}

// Nftables renders an output chain for the workload's account: established
// traffic and the listed destinations are accepted, every other new
// connection is counted, logged and rejected. Cloud metadata and link-local
// ranges are dropped first, whatever else is configured. Loopback is not a
// way around it: other applications' local services are refused like any
// other destination; only the local DNS stub (127.0.0.53) and the listed
// destinations are reachable there.
//
// The account must be the workload's own (Sandbox.User): rules keyed on
// root's uid would constrain the host, so no chain is rendered without one.
func Nftables(w *policy.Workload, targets []EgressTarget) string {
	if w.Spec.Sandbox.User == nil || w.Spec.Sandbox.User.UID == 0 {
		return ""
	}
	uid := w.Spec.Sandbox.User.UID
	name := "stit_" + strings.ReplaceAll(w.Metadata.Name, "-", "_")
	var b strings.Builder
	fmt.Fprintf(&b, "# Generated by STIT for workload %s. Starting state: every new outbound connection is refused.\n", w.Metadata.Name)
	fmt.Fprintf(&b, "table inet %s {\n", name)
	fmt.Fprintf(&b, "  chain output {\n    type filter hook output priority filter; policy accept;\n")
	fmt.Fprintf(&b, "    meta skuid != %d return\n", uid)
	fmt.Fprintf(&b, "    ip daddr { 169.254.0.0/16, 100.100.100.200 } counter drop comment \"link-local and cloud metadata\"\n")
	fmt.Fprintf(&b, "    ip6 daddr { fe80::/10, fd00:ec2::254 } counter drop comment \"link-local and cloud metadata\"\n")
	fmt.Fprintf(&b, "    ct state established,related accept\n")
	fmt.Fprintf(&b, "    ip daddr 127.0.0.53 meta l4proto { tcp, udp } th dport 53 accept comment \"local DNS stub\"\n")
	for _, t := range targets {
		family := "ip"
		if strings.Contains(t.Address, ":") {
			family = "ip6"
		}
		fmt.Fprintf(&b, "    %s daddr %s tcp dport %d ct state new accept comment \"%s\"\n", family, t.Address, t.Port, strings.ReplaceAll(t.Comment, "\"", "'"))
	}
	fmt.Fprintf(&b, "    counter log prefix \"stit-egress-deny %s \" reject with icmpx type admin-prohibited\n", w.Metadata.Name)
	fmt.Fprintf(&b, "  }\n}\n")
	return b.String()
}

// NetworkPolicy renders a Kubernetes NetworkPolicy with default-deny ingress
// and egress for the workload's pods plus explicit DNS and the listed
// destinations. It only constrains the network layer: HTTP method and path
// semantics need the application intermediary, and the cluster's CNI must
// actually enforce NetworkPolicy.
func NetworkPolicy(w *policy.Workload, namespace string, targets []EgressTarget, ingressFrom string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Generated by STIT for workload %s.\n", w.Metadata.Name)
	fmt.Fprintf(&b, "# Requires a CNI that enforces NetworkPolicy; verify NodePort, LoadBalancer, hostNetwork and IPv6 separately.\n")
	fmt.Fprintf(&b, "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: stit-%s\n  namespace: %s\nspec:\n", w.Metadata.Name, namespace)
	fmt.Fprintf(&b, "  podSelector:\n    matchLabels:\n      stit.io/workload: %s\n  policyTypes: [Ingress, Egress]\n", w.Metadata.Name)
	fmt.Fprintf(&b, "  ingress:\n")
	if ns, name, ok := strings.Cut(ingressFrom, "/"); ok && len(w.Spec.Sandbox.BindTCP) > 0 {
		fmt.Fprintf(&b, "    - from:\n        - namespaceSelector:\n            matchLabels:\n              kubernetes.io/metadata.name: %s\n          podSelector:\n            matchLabels:\n              app.kubernetes.io/name: %s\n      ports:\n", ns, name)
		for _, p := range w.Spec.Sandbox.BindTCP {
			fmt.Fprintf(&b, "        - {protocol: TCP, port: %d}\n", p)
		}
	} else {
		fmt.Fprintf(&b, "    []\n")
	}
	fmt.Fprintf(&b, "  egress:\n")
	fmt.Fprintf(&b, "    - to:\n        - namespaceSelector:\n            matchLabels:\n              kubernetes.io/metadata.name: kube-system\n          podSelector:\n            matchLabels:\n              k8s-app: kube-dns\n      ports:\n        - {protocol: UDP, port: 53}\n        - {protocol: TCP, port: 53}\n")
	for _, t := range targets {
		suffix := "/32"
		if strings.Contains(t.Address, ":") {
			suffix = "/128"
		}
		fmt.Fprintf(&b, "    - to:\n        - ipBlock:\n            cidr: %s%s\n      ports:\n        - {protocol: TCP, port: %d}\n", t.Address, suffix, t.Port)
	}
	return b.String()
}
