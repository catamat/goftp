package ssh

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"

	xssh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/catamat/goftp/internal/wire"
)

var errKey = errors.New("goftp: expected an Ed25519 or RSA (2048 to 8192 bits) key")

func supported(k crypto.PublicKey) bool {
	switch key := k.(type) {
	case ed25519.PublicKey:
		return len(key) == ed25519.PublicKeySize
	case *rsa.PublicKey:
		return key != nil && key.N != nil && key.N.Sign() > 0 && key.N.BitLen() >= 2048 &&
			key.N.BitLen() <= 8192 && key.E >= 3 && key.E <= 2147483647 && key.E%2 == 1
	}
	return false
}

// Only accept plain keys. A certificate or a security key has additional
// semantics which cannot be represented by the public crypto.PublicKey API.
func plainKey(key xssh.PublicKey) (crypto.PublicKey, error) {
	k, ok := key.(xssh.CryptoPublicKey)
	if !ok || key.Type() != xssh.KeyAlgoED25519 && key.Type() != xssh.KeyAlgoRSA {
		return nil, errKey
	}
	pub := k.CryptoPublicKey()
	if !supported(pub) {
		return nil, errKey
	}
	return pub, nil
}

func signer(key crypto.Signer) (xssh.Signer, error) {
	if key == nil || !supported(key.Public()) {
		return nil, errKey
	}
	s, err := xssh.NewSignerFromSigner(key)
	if err != nil || s.PublicKey().Type() != xssh.KeyAlgoRSA {
		return s, err
	}
	// The ssh-rsa wire key format is fine, but its SHA-1 signature is not.
	rsaSigner, ok := s.(xssh.AlgorithmSigner)
	if !ok {
		return nil, errKey
	}
	return xssh.NewSignerWithAlgorithms(rsaSigner, []string{xssh.KeyAlgoRSASHA512, xssh.KeyAlgoRSASHA256})
}

func Fingerprint(k crypto.PublicKey) string {
	if !supported(k) {
		return ""
	}
	pub, err := xssh.NewPublicKey(k)
	if err != nil {
		return ""
	}
	return xssh.FingerprintSHA256(pub)
}

func ParsePublicKey(data []byte) (crypto.PublicKey, error) {
	data = bytes.TrimSpace(data)
	if bytes.ContainsAny(data, "\r\n") {
		return nil, errKey
	}
	key, _, options, rest, err := xssh.ParseAuthorizedKey(data)
	if err != nil || len(options) != 0 || len(rest) != 0 || string(bytes.Fields(data)[0]) != key.Type() {
		return nil, errKey
	}
	return plainKey(key)
}

func hostVerifier(pin, file string) (xssh.HostKeyCallback, error) {
	if pin == "" && file == "" {
		return nil, wire.ErrHostKey
	}
	var check xssh.HostKeyCallback
	if file != "" {
		var err error
		check, err = knownhosts.New(file)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", wire.ErrHostKey, err)
		}
	}
	return func(addr string, remote net.Addr, key xssh.PublicKey) error {
		if _, err := plainKey(key); err != nil || pin != "" && pin != xssh.FingerprintSHA256(key) {
			return wire.ErrHostKey
		}
		if check != nil {
			if err := check(addr, remote, key); err != nil {
				return fmt.Errorf("%w: %w", wire.ErrHostKey, err)
			}
		}
		return nil
	}, nil
}

func ParsePrivateKey(data, passphrase []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errKey
	}
	var raw any
	var err error
	if block.Type == "ENCRYPTED PRIVATE KEY" {
		// x/crypto/ssh does not decode passphrase-protected PKCS#8.
		der, err := decryptPKCS8(block.Bytes, passphrase)
		if err != nil {
			return nil, err
		}
		defer clear(der)
		raw, err = x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return nil, err
		}
	} else {
		raw, err = xssh.ParseRawPrivateKey(data)
		var missing *xssh.PassphraseMissingError
		if block.Type == "OPENSSH PRIVATE KEY" && len(passphrase) != 0 && errors.As(err, &missing) {
			raw, err = xssh.ParseRawPrivateKeyWithPassphrase(data, passphrase)
		}
		if err != nil {
			return nil, err
		}
	}
	if k, ok := raw.(*ed25519.PrivateKey); ok {
		raw = *k
	}
	if k, ok := raw.(ed25519.PrivateKey); ok && (len(k) != ed25519.PrivateKeySize || !k.Equal(ed25519.NewKeyFromSeed(k.Seed()))) {
		return nil, errKey
	}
	k, ok := raw.(crypto.Signer)
	if !ok || !supported(k.Public()) {
		return nil, errKey
	}
	return k, nil
}
