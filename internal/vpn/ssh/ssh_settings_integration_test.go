//go:build linux && cgo

package ssh

// The DB-backed e2e halves of the extra inbound settings (v1.0.22): a real
// listener driven by the real x/crypto client, gated linux+cgo exactly like
// ssh_integration_test.go (whose TestMain, freePort, echo and mock-socks helpers
// this file reuses). CI runs this file.

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/ImSoheilPx/pxpanel/internal/database"
	"github.com/ImSoheilPx/pxpanel/internal/database/model"
	"github.com/ImSoheilPx/pxpanel/internal/vpn/defaults"

	"golang.org/x/crypto/ssh"
)

// sshSettingsInbound seeds one enabled inbound with a settings blob and binds its
// listener through the normal reconcile path.
func sshSettingsInbound(t *testing.T, settings string) *model.Inbound {
	t.Helper()
	if err := database.InitDB(t.TempDir() + "/test.db"); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	db := database.GetDB()
	port := freePort(t)
	ib := &model.Inbound{UserId: 1, Enable: true, Port: port, Protocol: defaults.ProtoSSH, Settings: settings, Tag: "inbound-ssh-settings"}
	if err := db.Create(ib).Error; err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	svc := &SshService{}
	if err := svc.ReconcileHostKeys(); err != nil {
		t.Fatalf("host keys: %v", err)
	}
	if err := svc.RestartServices(); err != nil {
		t.Fatalf("RestartServices: %v", err)
	}
	t.Cleanup(func() { svc.StopServices() })
	return ib
}

func sshDial(t *testing.T, port int, user, password string) *ssh.Client {
	t.Helper()
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password(password)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	client, err := ssh.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), cfg)
	if err != nil {
		t.Fatalf("ssh dial: %v", err)
	}
	return client
}

// directTCPIPPayload encodes a direct-tcpip channel-open body (RFC 4254 7.2) for
// the raw OpenChannel calls the maxSessions test needs (client.Dial would open
// exactly one channel and wait, hiding the cap).
func directTCPIPPayload(host string, port int) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint32(b, uint32(len(host)))
	b = append(b, host...)
	b = binary.BigEndian.AppendUint32(b, uint32(port))
	const orig = "127.0.0.1"
	b = binary.BigEndian.AppendUint32(b, uint32(len(orig)))
	b = append(b, orig...)
	return binary.BigEndian.AppendUint32(b, uint32(45678))
}

// TestSshServerMaxSessionsRejected opens maxSessions channels to the echo and
// expects the (max+1)th open to be refused with administratively-prohibited.
func TestSshServerMaxSessionsRejected(t *testing.T) {
	echoPort := startTCPEcho(t)
	ib := sshSettingsInbound(t, fmt.Sprintf(
		`{"maxSessions":2,"clients":[{"id":"max","password":"pw","email":"max@t","enable":true}]}`))
	stopSocks := startMockSocksConnectOnPort(t, 12300+ib.Id, "max@t")
	defer stopSocks()

	client := sshDial(t, ib.Port, "max", "pw")
	defer client.Close()

	var open []ssh.Channel
	defer func() {
		for _, ch := range open {
			ch.Close()
		}
	}()
	for i := 0; i < 2; i++ {
		ch, _, err := client.OpenChannel("direct-tcpip", directTCPIPPayload("127.0.0.1", echoPort))
		if err != nil {
			t.Fatalf("channel %d refused before the cap: %v", i+1, err)
		}
		open = append(open, ch)
	}
	_, _, err := client.OpenChannel("direct-tcpip", directTCPIPPayload("127.0.0.1", echoPort))
	if err == nil {
		t.Fatal("the (max+1)th channel was admitted; maxSessions is not enforced")
	}
	// The two live channels keep working after the refusal.
	msg := []byte("still-alive")
	if _, err := open[0].Write(msg); err != nil {
		t.Fatalf("write on an admitted channel after a refusal: %v", err)
	}
	got := make([]byte, len(msg))
	readChannelWithTimeout(t, open[0], got, 3*time.Second)
	if string(got) != string(msg) {
		t.Errorf("echo mismatch after refusal: got %q", got)
	}
}

// readChannelWithTimeout reads exactly len(buf) bytes from an ssh.Channel or fails
// the test after the deadline (readWithTimeout's net.Conn-shaped sibling).
func readChannelWithTimeout(t *testing.T, ch ssh.Channel, buf []byte, d time.Duration) {
	t.Helper()
	done := make(chan error, 1)
	go func() { _, err := io.ReadFull(ch, buf); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("read: %v", err)
		}
	case <-time.After(d):
		t.Fatal("read timed out")
	}
}

// TestSshServerIdleTimeoutCloses: an authenticated connection that forwards
// nothing is dropped by the server within roughly the idle window.
func TestSshServerIdleTimeoutCloses(t *testing.T) {
	ib := sshSettingsInbound(t, fmt.Sprintf(
		`{"idleTimeout":1,"clients":[{"id":"idle","password":"pw","email":"idle@t","enable":true}]}`))

	client := sshDial(t, ib.Port, "idle", "pw")
	defer client.Close()

	closed := make(chan error, 1)
	go func() { closed <- client.Wait() }()

	// idleTimeout=1s -> the watchdog ticks at 250ms and closes at >=1s idle. The
	// client's Wait must return well under 4s. Each sleep here is a 100ms slice.
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-closed:
			if err == nil {
				t.Error("connection closed without an error")
			}
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Fatal("an idle connection outlived the idle timeout")
}

// TestSshServerIdleTimeoutSparesActiveConnections: the same idle timeout with a
// channel that keeps exchanging bytes must NOT drop the connection.
func TestSshServerIdleTimeoutSparesActiveConnections(t *testing.T) {
	echoPort := startTCPEcho(t)
	ib := sshSettingsInbound(t, fmt.Sprintf(
		`{"idleTimeout":1,"clients":[{"id":"busy","password":"pw","email":"busy@t","enable":true}]}`))
	stopSocks := startMockSocksConnectOnPort(t, 12300+ib.Id, "busy@t")
	defer stopSocks()

	client := sshDial(t, ib.Port, "busy", "pw")
	defer client.Close()

	conn, err := client.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", echoPort))
	if err != nil {
		t.Fatalf("channel dial: %v", err)
	}
	defer conn.Close()

	// 3.5s of 500ms exchanges, over the 1s idle window. Sleeps are 500ms slices.
	for i := 0; i < 7; i++ {
		msg := []byte(fmt.Sprintf("keepalive-%d", i))
		if _, err := conn.Write(msg); err != nil {
			t.Fatalf("write %d on an active connection: %v", i, err)
		}
		got := make([]byte, len(msg))
		readWithTimeout(t, conn, got, 3*time.Second)
		time.Sleep(500 * time.Millisecond)
	}
}

// TestSshServerLoginGraceTimeDropsStalledHandshake: a TCP connection that never
// reaches the SSH version exchange is dropped after loginGraceTime, not held.
func TestSshServerLoginGraceTimeDropsStalledHandshake(t *testing.T) {
	ib := sshSettingsInbound(t, fmt.Sprintf(
		`{"loginGraceTime":1,"clients":[{"id":"slow","password":"pw","email":"slow@t","enable":true}]}`))

	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", ib.Port))
	if err != nil {
		t.Fatalf("tcp dial: %v", err)
	}
	defer conn.Close()

	// Say nothing. The server must close on us within roughly the grace window
	// (+ a generous scheduling margin). Each sleep is a 100ms slice.
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		buf := make([]byte, 1)
		if _, err := conn.Read(buf); err != nil {
			return // EOF/reset: the server dropped the stalled handshake
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("a stalled handshake outlived the login grace time")
}
