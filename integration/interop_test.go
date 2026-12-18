package integration_test

import (
	"bytes"
	"context"
	"crypto"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/catamat/goftp/client"
	"github.com/catamat/goftp/server"
)

func external(t *testing.T, tool string) string {
	t.Helper()
	if os.Getenv("GOFTP_INTEROP") != "1" {
		t.Skip("set GOFTP_INTEROP=1 to run external tool tests")
	}
	file, err := exec.LookPath(tool)
	if err != nil {
		t.Skip(err)
	}
	return file
}

func TestCurl(t *testing.T) {
	curl := external(t, "curl")
	for _, mode := range []client.Protocol{client.FTP, client.FTPS, client.FTPSImplicit} {
		t.Run(string(mode), func(t *testing.T) {
			e := setup(t, mode, nil)
			cert := filepath.Join(t.TempDir(), "ca.pem")
			must(t, os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.cert}), 0600))
			base := []string{"-q", "--noproxy", "*", "-fsS", "--max-time", "8", "-u", "test:secret"}
			scheme := "ftp"
			if mode != client.FTP {
				base = append(base, "--ssl-reqd", "--cacert", cert)
			}
			if mode == client.FTPSImplicit {
				scheme = "ftps"
			}
			url := fmt.Sprintf("%s://127.0.0.1:%d/test.bin", scheme, e.config.Port)
			data := bytes.Repeat([]byte("curl test\n"), 10000)
			for _, upload := range []bool{true, false} {
				args := append([]string(nil), base...)
				if upload {
					args = append(args, "-T", "-")
				}
				cmd := exec.CommandContext(t.Context(), curl, append(args, url)...)
				cmd.Stdin = bytes.NewReader(data)
				var errBuf bytes.Buffer
				cmd.Stderr = &errBuf
				out, err := cmd.Output()
				if err != nil {
					t.Fatalf("curl %v: %s", err, errBuf.String())
				}
				if !upload && !bytes.Equal(out, data) {
					t.Fatal("curl download differs")
				}
			}
		})
	}
}

func makeKey(t *testing.T, dir, name string) (string, crypto.Signer, string) {
	t.Helper()
	file := filepath.Join(dir, name)
	cmd := exec.CommandContext(t.Context(), external(t, "ssh-keygen"), "-q", "-t", "ed25519", "-N", "", "-f", file)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("keygen: %v %s", err, b)
	}
	data, err := os.ReadFile(file)
	must(t, err)
	signer, err := client.ParsePrivateKey(data, nil)
	must(t, err)
	pub, err := os.ReadFile(file + ".pub")
	must(t, err)
	key, err := server.ParsePublicKey(pub)
	must(t, err)
	if server.Fingerprint(key) != client.Fingerprint(signer.Public()) {
		t.Fatal("key mismatch")
	}
	return file, signer, string(pub)
}

func TestOpenSSHClient(t *testing.T) {
	sftp := external(t, "sftp")
	dir := t.TempDir()
	key, signer, _ := makeKey(t, dir, "user")
	_, host, public := makeKey(t, dir, "host")
	e := setup(t, client.SFTP, func(cfg *server.Config) {
		cfg.HostKey = host
		cfg.Users[0].PublicKeys = []crypto.PublicKey{signer.Public()}
		cfg.Users[0].Password = ""
	})
	known := filepath.Join(dir, "known_hosts")
	must(t, os.WriteFile(known, []byte(fmt.Sprintf("[127.0.0.1]:%d %s", e.config.Port, public)), 0600))
	src := filepath.Join(dir, "source")
	dst := filepath.Join(dir, "copy")
	data := bytes.Repeat([]byte("sftp-interop-"), 100000)
	must(t, os.WriteFile(src, data, 0600))
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, sftp, "-F", "/dev/null", "-b", "-", "-oIdentitiesOnly=yes", "-oStrictHostKeyChecking=yes", "-oUserKnownHostsFile="+known, "-oRekeyLimit=512K", "-P", fmt.Sprint(e.config.Port), "-i", key, "test@127.0.0.1")
	cmd.Stdin = strings.NewReader(fmt.Sprintf("mkdir data\nput %q data/a\nls data\nrename data/a data/b\nget data/b %q\nrm data/b\nrmdir data\nbye\n", src, dst))
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sftp: %v %s", err, b)
	}
	got, err := os.ReadFile(dst)
	must(t, err)
	if !bytes.Equal(got, data) {
		t.Fatal("OpenSSH download differs")
	}
}

// Use an inetd-style, single accepted loopback connection. No privileged
// port, service configuration or persistent authorized_keys is touched.
func TestOpenSSHServer(t *testing.T) {
	sshd := external(t, "sshd")
	dir := t.TempDir()
	host, hostKey, _ := makeKey(t, dir, "server")
	_, key, pub := makeKey(t, dir, "client")
	authorized := filepath.Join(dir, "authorized_keys")
	must(t, os.WriteFile(authorized, []byte(pub), 0600))
	user := os.Getenv("USER")
	if user == "" || user == "root" {
		t.Skip("requires unprivileged current user")
	}
	cfg := filepath.Join(dir, "sshd_config")
	text := fmt.Sprintf("HostKey %s\nAuthorizedKeysFile %s\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\nStrictModes no\nAllowUsers %s\nDisableForwarding yes\nPermitTTY no\nSubsystem sftp internal-sftp\nForceCommand internal-sftp -d %s\n", host, authorized, user, dir)
	must(t, os.WriteFile(cfg, []byte(text), 0600))
	l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(t, err)
	defer l.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	done := make(chan string, 1)
	go func() {
		conn, err := l.AcceptTCP()
		if err != nil {
			done <- err.Error()
			return
		}
		defer conn.Close()
		file, err := conn.File()
		if err != nil {
			done <- err.Error()
			return
		}
		defer file.Close()
		cmd := exec.CommandContext(ctx, sshd, "-i", "-e", "-f", cfg)
		var output bytes.Buffer
		cmd.Stdin, cmd.Stdout, cmd.Stderr = file, file, &output
		err = cmd.Run()
		done <- fmt.Sprintf("%v %s", err, &output)
	}()
	c, err := client.Dial(ctx, client.Config{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, Protocol: client.SFTP, Username: user, PrivateKey: key, HostKeySHA256: client.Fingerprint(hostKey.Public()), Timeout: 5 * time.Second})
	if err != nil {
		cancel()
		t.Fatalf("dial: %v, sshd: %s", err, <-done)
	}
	defer c.Close()
	p := filepath.ToSlash(filepath.Join(dir, "interop.bin"))
	data := bytes.Repeat([]byte("OpenSSH"), 200000)
	must(t, c.Write(ctx, p, bytes.NewReader(data)))
	var result bytes.Buffer
	must(t, c.Read(ctx, p, &result))
	if !bytes.Equal(result.Bytes(), data) {
		t.Fatal("OpenSSH server mismatch")
	}
	must(t, c.Remove(ctx, p))
	c.Close()
	<-done
}

func TestEncryptedPrivateKey(t *testing.T) {
	openssl := external(t, "openssl")
	cmd := exec.CommandContext(t.Context(), openssl, "genpkey", "-algorithm", "ED25519", "-aes-256-cbc", "-pass", "pass:temporary-test")
	data, err := cmd.Output()
	must(t, err)
	key, err := client.ParsePrivateKey(data, []byte("temporary-test"))
	must(t, err)
	if client.Fingerprint(key.Public()) == "" {
		t.Fatal("empty fingerprint")
	}
	if _, err := server.ParsePrivateKey(data, []byte("incorrect")); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
}
