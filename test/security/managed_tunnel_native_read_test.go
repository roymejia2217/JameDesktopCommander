//go:build linux

package managedtunnel_test

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const readUnit = "jdc-t011-managed-read.service"
const readStage = "/usr/lib/jdc-t011-managed-read"
const readHealth = "/tmp/jdc-t011-managed-read-health.sock"

type fixtureProcess struct {
	cmd   *exec.Cmd
	done  chan struct{}
	ready chan string
	err   error
}

func startFixtureProcess(t *testing.T, args ...string) *fixtureProcess {
	t.Helper()
	p := &fixtureProcess{
		cmd:  exec.Command("timeout", append([]string{"--kill-after=2s", "70s", "sudo", "-n", "--"}, args...)...),
		done: make(chan struct{}), ready: make(chan string, 1),
	}
	output, err := p.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	p.cmd.Stderr = p.cmd.Stdout
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		scan := bufio.NewScanner(output)
		for scan.Scan() {
			line := scan.Text()
			fmt.Println(line)
			if port, ok := strings.CutPrefix(line, "T011_MANAGED_ENDPOINT_READY:"); ok {
				select {
				case p.ready <- port:
				default:
				}
			}
		}
		p.err = errors.Join(scan.Err(), p.cmd.Wait())
		close(p.done)
	}()
	t.Cleanup(func() {
		select {
		case <-p.done:
		default:
			_ = p.cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-p.done:
			case <-time.After(5 * time.Second):
				t.Error("fixture process did not terminate")
			}
		}
	})
	return p
}

func (p *fixtureProcess) wait(t *testing.T) {
	t.Helper()
	select {
	case <-p.done:
		if p.err != nil {
			t.Fatal(p.err)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("fixture process failed to exit")
	}
}

func makeHostedPKI(t *testing.T, base string) string {
	t.Helper()
	dir := filepath.Join(base, "managed-pki")
	root(t, "mkdir", "-m", "0711", dir)
	root(t, "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-sha256",
		"-subj", "/CN=JDC Disposable CA", "-addext", "basicConstraints=critical,CA:TRUE",
		"-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", dir+"/ca.key", "-out", dir+"/ca.pem")
	for _, name := range []string{"server", "host", "wrong"} {
		prefix := dir + "/" + name
		usage := "clientAuth\n"
		if name == "server" {
			usage = "serverAuth\nsubjectAltName=IP:127.0.0.1\n"
		}
		ext := fixtureFile(t, t.TempDir(), "cert.ext", "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage="+usage)
		root(t, "openssl", "req", "-newkey", "rsa:2048", "-nodes", "-sha256", "-subj", "/CN=JDC Disposable "+name,
			"-keyout", prefix+".key", "-out", prefix+".csr")
		root(t, "openssl", "x509", "-req", "-in", prefix+".csr", "-CA", dir+"/ca.pem", "-CAkey", dir+"/ca.key",
			"-CAcreateserial", "-days", "1", "-sha256", "-extfile", ext, "-out", prefix+".pem")
		root(t, "chmod", "0600", prefix+".key")
		root(t, "chmod", "0644", prefix+".pem")
	}
	root(t, "chmod", "0600", dir+"/ca.key")
	root(t, "chmod", "0644", dir+"/ca.pem")
	// Deliberately provide an adversary's valid but unapproved certificate.
	root(t, "chmod", "0444", dir+"/wrong.key")
	return dir
}

// Reuse the production-format SQLite decoder with independent administrator
// custody. The root-only fixture publisher is not a production installer.
func stageManagedPolicy(t *testing.T, repo, privateParent, rootPath string) (string, string) {
	t.Helper()
	policyDir := "/etc/jdc-authority"
	root(t, "test", "!", "-e", policyDir)
	root(t, "test", "!", "-L", policyDir)
	root(t, "install", "-d", "-o", "root", "-g", "jdc-authority", "-m", "0750", policyDir)
	t.Cleanup(func() { cleanupRoot(t, "rmdir", policyDir) })
	fixture := filepath.Join(repo, "native/authority-service/target/debug/examples/managed_policy_fixture")
	root(t, "test", "-x", fixture)
	for _, epoch := range []string{"6", "7", "8"} {
		stage := privateParent + "/policy-" + epoch
		createDir(t, stage)
		for _, name := range []string{"policy.sqlite3", "policy-anchor"} {
			path := stage + "/" + name
			t.Cleanup(func() { cleanupRoot(t, "rm", "-f", "--", path) })
		}
		root(t, "env", "GITHUB_ACTIONS=true", "RUNNER_ENVIRONMENT=github-hosted",
			"GITHUB_REPOSITORY=roymejia2217/RDesktopCommander", fixture, epoch, stage, rootPath)
	}
	installFile(t, privateParent+"/policy-6/policy.sqlite3", policyDir+"/policy.sqlite3", "0640")
	installFile(t, privateParent+"/policy-7/policy-anchor", policyDir+"/policy-anchor", "0640")
	installFile(t, "/dev/null", policyDir+"/policy.lock", "0640")
	for _, name := range []string{"policy.sqlite3", "policy-anchor", "policy.lock"} {
		path := policyDir + "/" + name
		root(t, "chgrp", "jdc-authority", path)
		root(t, "-u", "jdc-authority", "--", "test", "-r", path)
		root(t, "-u", "jdc-authority", "--", "test", "!", "-w", path)
		for _, principal := range []string{"jdc-mcp-client", "nobody", account} {
			root(t, "-u", principal, "--", "test", "!", "-r", path)
			root(t, "-u", principal, "--", "test", "!", "-w", path)
		}
	}
	for _, principal := range []string{"jdc-authority", "jdc-mcp-client", "nobody", account} {
		root(t, "-u", principal, "--", "test", "!", "-w", policyDir)
	}
	root(t, "flock", "-n", "-x", policyDir+"/policy.lock", "true")
	for _, name := range []string{".policy-publish-inflight", ".policy-next.sqlite3", ".policy-next-anchor"} {
		path := policyDir + "/" + name
		t.Cleanup(func() { cleanupRoot(t, "rm", "-f", "--", path) })
	}
	return policyDir, privateParent + "/policy-7/policy.sqlite3"
}

func TestRootIssuedManagedOfficialTunnelRead(t *testing.T) {
	if os.Getenv("JDC_T011_HOSTED_MANAGED_READ") != "1" ||
		os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" ||
		os.Getenv("RUNNER_OS") != "Linux" || os.Getenv("GITHUB_REPOSITORY") != "roymejia2217/RDesktopCommander" || os.Geteuid() == 0 {
		t.Fatal("requires explicitly authorized disposable hosted Linux runner")
	}
	base := os.Getenv("JDC_T011_HOSTED_BASE")
	repo := os.Getenv("JDC_ACCEPTANCE_SOURCE_ROOT")
	binary := os.Getenv("JDC_T011_HOSTED_TUNNEL_BIN")
	if !regexp.MustCompile(`^/tmp/jdc-t011-storage\.[A-Za-z0-9]{8}$`).MatchString(base) ||
		!filepath.IsAbs(binary) || !filepath.IsAbs(repo) || root(t, "stat", "-c", "%u:%g:%a", base) != "0:0:711" {
		t.Fatal("invalid protected fixture stage")
	}
	for _, p := range []string{readStage, readHealth, "/run/credentials/" + readUnit, "/run/systemd/transient/" + readUnit,
		"/etc/systemd/system/" + readUnit, "/usr/lib/systemd/system/" + readUnit, "/lib/systemd/system/" + readUnit} {
		root(t, "test", "!", "-e", p)
		root(t, "test", "!", "-L", p)
	}
	state, _ := command(t, "systemctl", "show", "--property=LoadState", "--value", readUnit)
	if state != "not-found" {
		t.Fatal("refusing pre-existing or unverifiable service")
	}
	absentAccount(t, "passwd")
	absentAccount(t, "group")
	pki := makeHostedPKI(t, base)
	root(t, "systemd-sysusers", filepath.Join(repo, "packaging/experimental/linux/sysusers.d/jdc-managed-tunnel.conf"))
	t.Cleanup(func() {
		cleanupRoot(t, "userdel", account)
		if _, err := command(t, "getent", "group", account); err == nil {
			cleanupRoot(t, "groupdel", account)
		}
	})
	// Executable images belong on an executable, administrator-owned
	// installation filesystem, not on the volatile /run state filesystem.
	// Do not remount or relax the runner's security policy.
	for _, ancestor := range []string{"/", "/usr", "/usr/lib"} {
		root(t, "test", "!", "-L", ancestor)
		actual := root(t, "stat", "-c", "%u:%g:%a", ancestor)
		if actual != "0:0:755" {
			t.Fatalf("untrusted installation ancestor %s: %s", ancestor, actual)
		}
	}
	createDir(t, readStage)
	hostBinary := readStage + "/tunnel-client"
	installFile(t, binary, hostBinary, "0510")
	root(t, "chgrp", account, hostBinary)
	hostGID := must(t, "id", "-g", account)
	root(t, "-u", account, "--", "test", "!", "-r", hostBinary)
	root(t, "-u", account, "--", "test", "-x", hostBinary)
	if dumpPolicy := root(t, "cat", "/proc/sys/fs/suid_dumpable"); dumpPolicy != "0" && dumpPolicy != "2" {
		t.Fatal("unsupported host dump policy")
	}
	t.Logf("runtime mount: %s", must(t, "findmnt", "--noheadings", "--target", "/run", "--output", "TARGET,VFS-OPTIONS"))
	mountOptions := must(t, "findmnt", "--noheadings", "--target", hostBinary, "--output", "VFS-OPTIONS")
	t.Logf("official image mount options: %s", mountOptions)
	if strings.Contains(","+mountOptions+",", ",noexec,") {
		t.Fatal("official image filesystem forbids execution")
	}
	if root(t, "stat", "-c", "%u:%g:%a", readStage, hostBinary) != "0:0:755\n0:"+hostGID+":510" {
		t.Fatal("untrusted installed image custody")
	}
	if strings.Fields(root(t, "sha256sum", binary))[0] != strings.Fields(root(t, "sha256sum", hostBinary))[0] {
		t.Fatal("installed official image differs from verified candidate")
	}
	for _, user := range []string{account, "jdc-mcp-client", "nobody"} {
		for _, path := range []string{"/", "/usr", "/usr/lib", readStage, hostBinary} {
			root(t, "-u", user, "--", "test", "!", "-w", path)
		}
	}
	// Validate execution as the actual service principal before staging
	// any credential or starting the confined service.
	if !strings.HasPrefix(root(t, "-u", account, "--", hostBinary, "--version"), "0.0.21+714f2d67844b660af25754f1d19b0360b346b13b") {
		t.Fatal("official tunnel identity mismatch")
	}
	for _, name := range []string{"ca.pem", "host.pem"} {
		installFile(t, pki+"/"+name, readStage+"/"+name, "0644")
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal("cannot generate disposable control-plane credential")
	}
	key := "jdc-disposable-" + hex.EncodeToString(nonce[:])
	// The manager binds a protected source into the service's private mount
	// namespace. Unlike a service-UID-readable host credential directory,
	// the source has a root-only ancestor and the host destination is empty.
	privateParent := readStage + "/private"
	credentialSource := privateParent + "/credentials"
	credentials := readStage + "/credentials"
	root(t, "install", "-d", "-o", "root", "-g", "root", "-m", "0700", privateParent)
	t.Cleanup(func() { cleanupRoot(t, "rmdir", privateParent) })
	root(t, "install", "-d", "-o", "root", "-g", account, "-m", "0550", credentialSource)
	t.Cleanup(func() { cleanupRoot(t, "rmdir", credentialSource) })
	root(t, "install", "-d", "-o", "root", "-g", "root", "-m", "0700", credentials)
	t.Cleanup(func() { cleanupRoot(t, "rmdir", credentials) })
	for name, source := range map[string]string{
		"host.key": pki + "/host.key",
		"api.key":  fixtureFile(t, t.TempDir(), "key", key),
	} {
		destination := credentialSource + "/" + name
		root(t, "install", "-o", "root", "-g", account, "-m", "0440", source, destination)
		t.Cleanup(func() { cleanupRoot(t, "rm", "-f", "--", destination) })
		if root(t, "stat", "-c", "%u:%g:%a", destination) != "0:"+hostGID+":440" {
			t.Fatal("unexpected credential custody")
		}
	}
	if root(t, "stat", "-c", "%u:%g:%a", privateParent, credentialSource, credentials) != "0:0:700\n0:"+hostGID+":550\n0:0:700" {
		t.Fatal("unexpected private mount directory custody")
	}
	// Attach the profile atomically at exec of the exact root-owned image.
	// Private mount/credential custody is independent of this ptrace denial.
	profiles := root(t, "cat", "/sys/kernel/security/apparmor/profiles")
	if strings.Contains(profiles, hostBinary+" (") {
		t.Fatal("unexpected pre-existing host profile")
	}
	profile := readStage + "/host.apparmor"
	installFile(t, fixtureFile(t, t.TempDir(), "host.apparmor", fmt.Sprintf("%q {\n  /** rwmkl,\n  %q ix,\n  network,\n  unix,\n  signal,\n  deny ptrace (readby, tracedby), # codespell:ignore readby\n}\n", hostBinary, hostBinary)), profile, "0600")
	root(t, "apparmor_parser", "-a", "-K", profile)
	t.Cleanup(func() {
		cleanupRoot(t, "apparmor_parser", "-R", "-K", profile)
		if strings.Contains(root(t, "cat", "/sys/kernel/security/apparmor/profiles"), hostBinary+" (") {
			t.Error("host profile remains loaded")
		}
	})
	if !strings.Contains(root(t, "cat", "/sys/kernel/security/apparmor/profiles"), hostBinary+" (enforce)") {
		t.Fatal("host profile not enforced")
	}
	serviceUID := must(t, "id", "-u", "jdc-authority")
	serviceGID := must(t, "id", "-g", "jdc-authority")
	clientUID := must(t, "id", "-u", "jdc-mcp-client")
	hostUID := must(t, "id", "-u", account)
	if hostUID == "0" || hostUID == clientUID || hostUID == serviceUID || hostUID == strconv.Itoa(os.Geteuid()) {
		t.Fatal("non-distinct protected host identity")
	}
	for _, user := range []string{"jdc-mcp-client", "nobody"} {
		for _, file := range []string{pki + "/server.key", pki + "/host.key", pki + "/ca.key", credentialSource + "/api.key"} {
			root(t, "test", "-f", file)
			root(t, "-u", user, "--", "test", "!", "-r", file)
		}
	}
	peer := base + "/peered-read-proof"
	socket := base + "/peer-socket/managed.sock"
	issuer := base + "/peer-socket/managed-issuer.sock"
	policyDir, currentDB := stageManagedPolicy(t, repo, privateParent, base+"/service-volume")
	// A valid old database and the independently retained current witness
	// must not even open the native broker listener after a restart.
	brokerArgs := []string{"unshare", "--mount", "--propagation", "private", "--",
		"setpriv", "--reuid=" + serviceUID, "--regid=" + serviceGID, "--clear-groups", "--",
		peer, "serve-hosted-tunnel", base + "/service-volume", socket, issuer}
	_, rollbackErr := command(t, "sudo", append([]string{"-n", "--"}, brokerArgs...)...)
	var rollbackExit *exec.ExitError
	if !errors.As(rollbackErr, &rollbackExit) || rollbackExit.ExitCode() != 1 ||
		strings.TrimSpace(string(rollbackExit.Stderr)) != "E_PEER_PROOF_POLICY" {
		t.Fatal("old policy image did not yield the exact native startup denial")
	}
	for _, path := range []string{socket, issuer} {
		root(t, "test", "!", "-e", path)
		root(t, "test", "!", "-L", path)
	}
	fmt.Println("T011_LINUX_MANAGED_POLICY_ROLLBACK_DENIED_NONRELEASE")
	root(t, "install", "-o", "root", "-g", "jdc-authority", "-m", "0640", currentDB, policyDir+"/policy.sqlite3")
	broker := startFixtureProcess(t, brokerArgs...)
	readyDeadline := time.NewTimer(3 * time.Second)
	defer readyDeadline.Stop()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
ready:
	for {
		a, e1 := os.Stat(socket)
		b, e2 := os.Stat(issuer)
		if e1 == nil && e2 == nil && a.Mode()&os.ModeSocket != 0 && b.Mode()&os.ModeSocket != 0 {
			break ready
		}
		select {
		case <-broker.done:
			t.Fatal("native broker exited before readiness")
		case <-readyDeadline.C:
			t.Fatal("native broker readiness timeout")
		case <-tick.C:
		}
	}
	_, lockErr := command(t, "sudo", "-n", "flock", "-n", "-E", "73", "-x", policyDir+"/policy.lock", "true")
	var lockExit *exec.ExitError
	if !errors.As(lockErr, &lockExit) || lockExit.ExitCode() != 73 {
		t.Fatal("independent publisher acquired exclusive policy lock while broker was live")
	}
	publisherSource := filepath.Join(repo, "native/authority-service/target/debug/examples/managed_policy_fixture")
	publisher := base + "/managed-policy-publisher"
	installFile(t, publisherSource, publisher, "0555")
	if strings.Fields(root(t, "sha256sum", publisher))[0] != strings.Fields(root(t, "sha256sum", publisherSource))[0] {
		t.Fatal("policy publisher image mismatch")
	}
	publisherEnv := []string{"env", "GITHUB_ACTIONS=true", "RUNNER_ENVIRONMENT=github-hosted",
		"GITHUB_REPOSITORY=roymejia2217/RDesktopCommander", publisher}
	expectPublicationDenied := func(args ...string) {
		t.Helper()
		_, err := command(t, "sudo", args...)
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 ||
			strings.TrimSpace(string(exit.Stderr)) != "E_MANAGED_POLICY_PUBLICATION_DENIED" {
			t.Fatal("expected exact administrative publication denial")
		}
	}
	expectPublicationDenied(append([]string{"-n", "--"}, append(publisherEnv, "begin")...)...)
	root(t, "test", "!", "-e", policyDir+"/.policy-publish-inflight")
	sdk := startFixtureProcess(t, "env", "GITHUB_ACTIONS=true", "RUNNER_ENVIRONMENT=github-hosted", peer,
		"issue-sdk", issuer, socket, base+"/sdk-node", base+"/t011-hosted-managed-tunnel-read.mjs")
	var port string
	select {
	case port = <-sdk.ready:
	case <-sdk.done:
		t.Fatal("issued client exited before readiness")
	case <-time.After(12 * time.Second):
		t.Fatal("issued client readiness timeout")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n <= 0 || n > 65535 {
		t.Fatal("invalid issued endpoint port")
	}
	endpoint := "https://127.0.0.1:" + port + "/mcp"
	// The same UID as the issued SDK must reach the actual HTTPS listener
	// but neither authenticate nor read the private source/staged keys.
	args := []string{"-u", "jdc-mcp-client", "--", "curl", "--silent", "--show-error", "--max-time", "5",
		"--noproxy", "*", "--cacert", pki + "/ca.pem", "--output", "/dev/null", "--write-out", "%{http_code}"}
	if out, err := command(t, "sudo", append([]string{"-n"}, append(args, endpoint)...)...); err == nil || out != "000" {
		t.Fatal("missing client certificate was not rejected at TLS")
	}
	if out := root(t, append(args, "--cert", pki+"/wrong.pem", "--key", pki+"/wrong.key", endpoint)...); out != "403" {
		t.Fatal("same-CA unapproved leaf reached MCP")
	}
	root(t, "-u", "nobody", "--", peer, "deny", socket)
	root(t, "-u", "jdc-mcp-client", "--", peer, "impersonate", socket)
	root(t, "-u", "jdc-mcp-client", "--", "test", "!", "-r", base+"/client-state/server.key")
	plane := newManagedPlane(t, key, "tunnel_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", []json.RawMessage{
		rpcCommand("init", `{"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"jdc-acceptance","version":"1"}}}`),
		rpcCommand("ack", `{"jsonrpc":"2.0","method":"notifications/initialized"}`),
		rpcCommand("outside", `{"jsonrpc":"2.0","id":"outside","method":"tools/call","params":{"name":"read_file","arguments":{"path":"/outside.bin"}}}`),
		rpcCommand("shell", `{"jsonrpc":"2.0","id":"shell","method":"tools/call","params":{"name":"start_process","arguments":{"command":"echo forbidden"}}}`),
		rpcCommand("read", `{"jsonrpc":"2.0","id":"read","method":"tools/call","params":{"name":"read_file","arguments":{"path":"/managed/service.bin"}}}`),
	})
	if plane.BaseURL().Hostname() != "127.0.0.1" {
		t.Fatal("test provider must listen on IPv4 loopback")
	}
	plane.mu.Lock()
	plane.paused = true
	plane.mu.Unlock()
	t.Cleanup(func() {
		if t.Failed() {
			if log, err := command(t, "sudo", "-n", "journalctl", "-u", readUnit, "--no-pager", "-n", "80"); err == nil {
				t.Log(log)
			}
		}
		if _, err := command(t, "sudo", "-n", "systemctl", "stop", readUnit); err != nil {
			state, probe := command(t, "sudo", "-n", "systemctl", "show", "--property=LoadState", "--value", readUnit)
			if probe != nil || state != "not-found" {
				t.Error("managed host stop failed")
			}
		}
	})
	root(t, "systemd-run", "--unit="+readUnit, "--collect", "--service-type=exec",
		"--property=User="+account, "--property=Group="+account, "--property=WorkingDirectory="+readStage,
		"--setenv=HOME=/tmp", "--setenv=XDG_CONFIG_HOME=/tmp/jdc-t011-config",
		"--property=BindReadOnlyPaths="+credentialSource+":"+credentials,
		"--property=ProtectSystem=strict", "--property=ProtectHome=yes", "--property=PrivateTmp=yes", "--property=PrivateDevices=yes",
		"--property=PrivateMounts=yes", "--property=NoNewPrivileges=yes", "--property=CapabilityBoundingSet=",
		"--property=RestrictNamespaces=yes", "--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
		"--property=IPAddressDeny=any", "--property=IPAddressAllow=localhost", "--property=KillMode=control-group",
		"--property=UMask=0077", "--property=RuntimeMaxSec=55s",
		hostBinary, "run", "--control-plane.base-url="+plane.BaseURL().String(), "--control-plane.tunnel-id=tunnel_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"--control-plane.api-key=file:"+credentials+"/api.key", "--ca-bundle="+readStage+"/ca.pem",
		"--mcp.server-url=channel=main,url="+endpoint+",client-cert="+readStage+"/host.pem,client-key="+credentials+"/host.key",
		"--health.unix-socket="+readHealth, "--open-web-ui=false", "--allow-remote-ui=false", "--cloudflared.managed=false")
	select {
	case <-plane.firstPoll:
	case <-plane.done:
		t.Fatal("control plane rejected host before admission")
	case <-time.After(10 * time.Second):
		t.Fatal("official host did not poll")
	}
	pid := root(t, "systemctl", "show", "--property=MainPID", "--value", readUnit)
	if n, err := strconv.Atoi(pid); err != nil || n <= 1 {
		t.Fatal("official service missing main process")
	}
	if root(t, "readlink", "-f", "/proc/"+pid+"/exe") != hostBinary {
		t.Fatal("wrong official service image")
	}
	status := root(t, "cat", "/proc/"+pid+"/status")
	if !strings.Contains(status, "Uid:\t"+hostUID+"\t"+hostUID+"\t"+hostUID+"\t"+hostUID+"\n") {
		t.Fatal("incorrect protected host token")
	}
	proc := "/proc/" + pid
	if root(t, "cat", proc+"/attr/apparmor/current") != hostBinary+" (enforce)" ||
		!strings.Contains(status, "NoNewPrivs:\t1\n") || !strings.Contains(status, "CapEff:\t0000000000000000\n") {
		t.Fatal("protected official host confinement not established")
	}
	hostKey := proc + "/root" + credentials + "/host.key"
	if strings.Fields(root(t, "sha256sum", hostKey))[0] != strings.Fields(root(t, "sha256sum", pki+"/host.key"))[0] ||
		strings.Fields(root(t, "sha256sum", proc+"/root"+credentials+"/api.key"))[0] != strings.Fields(root(t, "sha256sum", credentialSource+"/api.key"))[0] {
		t.Fatal("official host credential custody mismatch")
	}
	mountFlags := root(t, "findmnt", "--task", pid, "--noheadings", "--mountpoint", credentials, "--output", "VFS-OPTIONS")
	if !strings.Contains(","+mountFlags+",", ",ro,") {
		t.Fatal("credential mount is not read-only")
	}
	for _, name := range []string{"host.key", "api.key"} {
		root(t, "test", "!", "-e", credentials+"/"+name)
	}
	root(t, "test", "-S", proc+"/root"+readHealth)
	root(t, "test", "!", "-e", readHealth)
	for _, user := range []string{"jdc-mcp-client", "nobody", account} {
		root(t, "-u", user, "--", "test", "!", "-r", pki+"/host.key")
		root(t, "-u", user, "--", "test", "!", "-r", credentialSource+"/host.key")
		root(t, "-u", user, "--", "test", "!", "-r", credentialSource+"/api.key")
		root(t, "-u", user, "--", "test", "!", "-r", credentials+"/host.key")
		root(t, "-u", user, "--", "test", "!", "-r", credentials+"/api.key")
		root(t, "-u", user, "--", "test", "!", "-r", hostKey)
		root(t, "-u", user, "--", "test", "!", "-r", proc+"/root"+credentials+"/api.key")
		root(t, "-u", user, "--", "test", "!", "-w", proc+"/root"+readHealth)
		// A copied public certificate and the real credential reference must
		// not let an independent process authenticate, even at the host UID.
		out, err := command(t, "sudo", "-n", "-u", user, "--", "curl", "--silent", "--max-time", "5",
			"--noproxy", "*", "--cacert", pki+"/ca.pem", "--cert", readStage+"/host.pem",
			"--key", credentials+"/host.key", "--output", "/dev/null", "--write-out", "%{http_code}", endpoint)
		if err == nil || out != "000" {
			t.Fatal("copied host configuration unexpectedly authenticated")
		}
		if _, err := command(t, "sudo", "-n", "-u", user, "--", "readlink", proc+"/root"); err == nil {
			t.Fatal("unissued process can inspect protected host namespace")
		}
	}
	plane.mu.Lock()
	plane.paused = false
	plane.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	if err := plane.WaitUntilIdle(ctx); err != nil {
		t.Fatal(err)
	}
	for _, frame := range plane.terminalResponses(t) {
		if frame.RequestID != "read" && frame.RequestID != "outside" && frame.RequestID != "shell" {
			continue
		}
		var reply struct {
			Result struct {
				IsError bool                          `json:"isError"`
				Content []struct{ Type, Text string } `json:"content"`
			} `json:"result"`
		}
		if frame.ResponseCode != http.StatusOK || json.Unmarshal(frame.JSONResponse, &reply) != nil ||
			len(reply.Result.Content) != 1 || reply.Result.Content[0].Type != "text" {
			t.Fatal("invalid managed read response")
		}
		if frame.RequestID == "read" {
			if reply.Result.IsError || reply.Result.Content[0].Text != "SERVICE_DOMAIN_BYTES" {
				t.Fatal("protected native bytes not returned")
			}
		} else if !reply.Result.IsError || strings.Contains(reply.Result.Content[0].Text, "SERVICE_DOMAIN_BYTES") {
			t.Fatal("unauthorized MCP operation admitted")
		}
	}
	sdk.wait(t)
	broker.wait(t)
	root(t, "flock", "-n", "-x", policyDir+"/policy.lock", "true")
	fmt.Println("T011_LINUX_MANAGED_POLICY_LEASE_RELEASED_NONRELEASE")
	// The actual administrator publishes an explicit deny-all generation.
	// The old generation cannot be reused during the durable intent or
	// after publication, even after restarting the broker.
	expectPublicationDenied(append([]string{"-n", "-u", "jdc-authority", "--"}, append(publisherEnv, "begin")...)...)
	root(t, append(publisherEnv, "begin")...)
	root(t, "test", "-f", policyDir+"/.policy-publish-inflight")
	deniedSocket := base + "/peer-socket/revoked.sock"
	deniedIssuer := base + "/peer-socket/revoked-issuer.sock"
	denyArgs := append(append([]string(nil), brokerArgs[:len(brokerArgs)-2]...), deniedSocket, deniedIssuer)
	assertBrokerDenied := func() {
		t.Helper()
		_, err := command(t, "sudo", append([]string{"-n", "--"}, denyArgs...)...)
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 ||
			strings.TrimSpace(string(exit.Stderr)) != "E_PEER_PROOF_POLICY" {
			t.Fatal("broker admitted an unavailable or revoked policy")
		}
		for _, path := range []string{deniedSocket, deniedIssuer} {
			root(t, "test", "!", "-e", path)
			root(t, "test", "!", "-L", path)
		}
	}
	assertBrokerDenied()
	root(t, append(publisherEnv, "commit", privateParent+"/policy-8/policy.sqlite3")...)
	root(t, "test", "!", "-e", policyDir+"/.policy-publish-inflight")
	root(t, append([]string{"-u", "jdc-authority", "--"}, append(publisherEnv, "snapshot-revoked")...)...)
	assertBrokerDenied()
	fmt.Println("T011_LINUX_ADMIN_PUBLICATION_REVOKES_RESTARTED_BROKER_NONRELEASE")
	fmt.Println("T011_LINUX_SYSTEMD_OFFICIAL_HOST_TO_ISSUED_NATIVE_READ_PASS_NONRELEASE")
}
