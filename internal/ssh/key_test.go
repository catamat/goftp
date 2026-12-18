package ssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	xssh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/catamat/goftp/internal/wire"
)

func TestRSA(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ParsePrivateKey(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := signer(k)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := ParsePublicKey(xssh.MarshalAuthorizedKey(s.PublicKey()))
	if err != nil || !key.PublicKey.Equal(remote) {
		t.Fatalf("public key roundtrip: %v", err)
	}
	msg := []byte("test")
	rsaSigner := s.(xssh.AlgorithmSigner)
	for _, name := range []string{xssh.KeyAlgoRSASHA256, xssh.KeyAlgoRSASHA512} {
		sig, err := rsaSigner.SignWithAlgorithm(rand.Reader, msg, name)
		if err != nil {
			t.Fatal(err)
		}
		if s.PublicKey().Verify(msg, sig) != nil || s.PublicKey().Verify([]byte("other"), sig) == nil {
			t.Fatal("signature verification")
		}
	}
	if _, err := rsaSigner.SignWithAlgorithm(rand.Reader, msg, xssh.KeyAlgoRSA); err == nil {
		t.Fatal("SHA-1 signature allowed")
	}
	for _, bits := range []int{1024, 8193} {
		if Fingerprint(&rsa.PublicKey{E: 65537, N: new(big.Int).Lsh(big.NewInt(1), uint(bits-1))}) != "" {
			t.Errorf("accepted %d-bit RSA key", bits)
		}
	}
}

func TestEncryptedOpenSSH(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pass := []byte("temporary test key")
	block, err := xssh.MarshalPrivateKeyWithPassphrase(priv, "test", pass)
	if err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(block)
	for _, bad := range [][]byte{nil, []byte("wrong")} {
		if _, err := ParsePrivateKey(data, bad); err == nil {
			t.Fatal("opened encrypted key without correct passphrase")
		}
	}
	key, err := ParsePrivateKey(data, pass)
	if err != nil || !pub.Equal(key.Public()) {
		t.Fatalf("OpenSSH key roundtrip: %v", err)
	}
}

func TestKnownHosts(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := xssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	entry := " " + string(xssh.MarshalAuthorizedKey(key))
	known := filepath.Join(t.TempDir(), "known_hosts")
	remote := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2022}
	pin := Fingerprint(pub)
	check := func(addr, pin string) error {
		verify, err := hostVerifier(pin, known)
		if err != nil {
			return err
		}
		return verify(addr, remote, key)
	}
	for _, names := range []string{"[localhost]:2022", knownhosts.HashHostname("[localhost]:2022")} {
		if err := os.WriteFile(known, []byte(names+entry), 0600); err != nil {
			t.Fatal(err)
		}
		for _, match := range []string{"", pin} {
			if err := check("localhost:2022", match); err != nil {
				t.Fatal(err)
			}
		}
		if err := check("localhost:2022", "wrong"); !errors.Is(err, wire.ErrHostKey) {
			t.Fatal("wrong pin accepted", err)
		}
		if err := check("localhost:22", pin); !errors.Is(err, wire.ErrHostKey) {
			t.Fatal("wrong port accepted", err)
		}
		if err := os.WriteFile(known, []byte(names+entry+"@revoked "+names+entry), 0600); err != nil {
			t.Fatal(err)
		}
		if err := check("localhost:2022", pin); !errors.Is(err, wire.ErrHostKey) {
			t.Fatal("revoked key accepted", err)
		}
	}
}

func TestPublicKeyFormat(t *testing.T) {
	key, err := xssh.NewPublicKey(make(ed25519.PublicKey, ed25519.PublicKeySize))
	if err != nil {
		t.Fatal(err)
	}
	line := string(xssh.MarshalAuthorizedKey(key))
	for _, data := range []string{"", "restrict " + line, line + line, strings.Replace(line, "ssh-ed25519", "ssh-rsa", 1)} {
		if _, err := ParsePublicKey([]byte(data)); err == nil {
			t.Errorf("unexpectedly accepted %q", data)
		}
	}
}

func FuzzPublicKey(f *testing.F) {
	f.Add([]byte{0, 0, 0, 5})
	key, _ := xssh.NewPublicKey(make(ed25519.PublicKey, ed25519.PublicKeySize))
	f.Add(xssh.MarshalAuthorizedKey(key))
	f.Fuzz(func(t *testing.T, b []byte) {
		k, err := ParsePublicKey(b)
		if err == nil && Fingerprint(k) == "" {
			t.Fatal("accepted unusable key")
		}
	})
}
