//go:build windows

package managedtunnel_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func windowsPKI(t *testing.T, dir string) {
	t.Helper()
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "JDC ephemeral CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	for i, name := range []string{"host", "server", "wrong"} {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), Subject: pkix.Name{CommonName: name}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		if name == "server" {
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		write(name+".pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		write(name+".key", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	}
}

func TestWindowsSCMOfficialHostRead(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || os.Getenv("RUNNER_OS") != "Windows" || os.Getenv("GITHUB_REPOSITORY") != "roymejia2217/RDesktopCommander" || os.Getenv("JDC_T011_WINDOWS_MANAGED_READ") != "1" {
		t.Fatal("disposable hosted Windows runner required")
	}
	repo, bin, root := os.Getenv("JDC_ACCEPTANCE_SOURCE_ROOT"), os.Getenv("JDC_T011_HOSTED_TUNNEL_BIN"), os.Getenv("RUNNER_TEMP")
	if !filepath.IsAbs(repo) || !filepath.IsAbs(bin) || !filepath.IsAbs(root) {
		t.Fatal("absolute fixture inputs required")
	}
	dir, err := os.MkdirTemp(root, "jdc-t011-win-host-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error("fixture cleanup failed", err)
		}
	})
	if out, err := exec.Command("icacls.exe", dir, "/inheritance:r", "/grant:r", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F").CombinedOutput(); err != nil {
		t.Fatalf("fixture ACL: %v %s", err, out)
	}
	windowsPKI(t, dir)
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	key := hex.EncodeToString(nonce)
	if err := os.WriteFile(filepath.Join(dir, "api.key"), []byte(key), 0600); err != nil {
		t.Fatal(err)
	}
	plane := newManagedPlane(t, key, "tunnel_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", []json.RawMessage{
		rpcCommand("init", `{"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"jdc-acceptance","version":"1"}}}`),
		rpcCommand("ack", `{"jsonrpc":"2.0","method":"notifications/initialized"}`),
		rpcCommand("outside", `{"jsonrpc":"2.0","id":"outside","method":"tools/call","params":{"name":"read_file","arguments":{"path":"/outside.bin"}}}`),
		rpcCommand("shell", `{"jsonrpc":"2.0","id":"shell","method":"tools/call","params":{"name":"start_process","arguments":{"command":"echo forbidden"}}}`),
		rpcCommand("read", `{"jsonrpc":"2.0","id":"read","method":"tools/call","params":{"name":"read_file","arguments":{"path":"/managed/service.bin"}}}`),
	})
	if plane.BaseURL().Hostname() != "127.0.0.1" {
		t.Fatal("control plane not loopback")
	}
	plane.mu.Lock()
	plane.paused = true
	plane.mu.Unlock()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "host-plan.txt"), []byte(plane.BaseURL().Port()+"\n"+port), 0600); err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("invalid CA")
	}
	wrong, err := tls.LoadX509KeyPair(filepath.Join(dir, "wrong.pem"), filepath.Join(dir, "wrong.key"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "pwsh.exe", "-NoProfile", "-File", filepath.Join(repo, "test", "security", "t011-windows-scm-acceptance.ps1"), "-ManagedHostInput", dir, "-OfficialTunnelBinary", bin)
	cmd.Dir = repo
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var result error
	go func() { result = cmd.Wait(); close(done) }()
	defer func() {
		<-done
		if result != nil {
			t.Error("SCM controller failed", result)
		}
	}()
	select {
	case <-plane.firstPoll:
	case <-plane.done:
		t.Fatal("control plane rejected host")
	case <-done:
		t.Fatal("controller exited before host admission")
	case <-time.After(150 * time.Second):
		t.Fatal("host did not poll")
	}
	endpoint := "https://127.0.0.1:" + port + "/mcp"
	request := func(cert []tls.Certificate) (int, error) {
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: cert, MinVersion: tls.VersionTLS12}, DisableKeepAlives: true}
		defer tr.CloseIdleConnections()
		cl := &http.Client{Transport: tr, Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := cl.Post(endpoint, "application/json", strings.NewReader("{}"))
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		return resp.StatusCode, nil
	}
	deadline := time.Now().Add(12 * time.Second)
	for {
		code, err := request([]tls.Certificate{wrong})
		if err == nil {
			if code != 403 {
				t.Fatal("wrong certificate reached MCP", code)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("MCP TLS endpoint unavailable")
		}
		select {
		case <-done:
			t.Fatal("controller exited before endpoint readiness")
		case <-time.After(100 * time.Millisecond):
		}
	}
	if code, err := request(nil); err == nil || code != 0 {
		t.Fatal("missing certificate was not rejected")
	}
	if code, err := request([]tls.Certificate{wrong}); err != nil || code != 403 {
		t.Fatal("TLS denial not independently confirmed")
	}
	plane.mu.Lock()
	plane.paused = false
	plane.mu.Unlock()
	readCtx, stop := context.WithTimeout(context.Background(), 35*time.Second)
	defer stop()
	if err := plane.WaitUntilIdle(readCtx); err != nil {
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
		if frame.ResponseCode != http.StatusOK || json.Unmarshal(frame.JSONResponse, &reply) != nil || len(reply.Result.Content) != 1 || reply.Result.Content[0].Type != "text" {
			t.Fatal("invalid response")
		}
		if frame.RequestID == "read" {
			if reply.Result.IsError || reply.Result.Content[0].Text != "SERVICE_DOMAIN_BYTES" {
				t.Fatal("exact native bytes missing")
			}
		} else if !reply.Result.IsError || strings.Contains(reply.Result.Content[0].Text, "SERVICE_DOMAIN_BYTES") {
			t.Fatal("unauthorized operation admitted")
		}
	}
	<-done
	if result != nil {
		t.Fatal("SCM controller failed", result)
	}
	fmt.Println("T011_WINDOWS_SCM_OFFICIAL_HOST_EXACT_BYTES_PASS_NONRELEASE")
}
