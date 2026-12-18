// Package ssh adapts x/crypto/ssh to a single SFTP subsystem per connection.
package ssh

import (
	"crypto"
	"fmt"
	"io"
	"net"
	"strings"

	xssh "golang.org/x/crypto/ssh"

	"github.com/catamat/goftp/internal/wire"
)

const version = "SSH-2.0-GoFTP"

func transport() xssh.Config {
	return xssh.Config{
		RekeyThreshold: 1 << 30,
		KeyExchanges:   []string{xssh.KeyExchangeCurve25519},
		Ciphers:        []string{xssh.CipherAES256GCM, xssh.CipherAES128GCM},
		MACs:           []string{xssh.HMACSHA256},
	}
}

func signatures() []string {
	return []string{xssh.KeyAlgoED25519, xssh.KeyAlgoRSASHA512, xssh.KeyAlgoRSASHA256}
}

type ClientConfig struct {
	Username, Password        string
	PrivateKey                crypto.Signer
	HostKeySHA256, KnownHosts string
}

type subsystem struct{ Name string }

func (c ClientConfig) Open(conn net.Conn, addr string) (io.ReadWriteCloser, error) {
	verify, err := hostVerifier(c.HostKeySHA256, c.KnownHosts)
	if err != nil {
		return nil, err
	}
	auth := xssh.Password(c.Password)
	if c.PrivateKey != nil {
		key, err := signer(c.PrivateKey)
		if err != nil {
			return nil, err
		}
		auth = xssh.PublicKeys(key)
	}
	cfg := &xssh.ClientConfig{
		Config: transport(), ClientVersion: version,
		User: c.Username, Auth: []xssh.AuthMethod{auth},
		HostKeyCallback: verify, HostKeyAlgorithms: signatures(),
	}
	session, channels, requests, err := xssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		// x/crypto/ssh has no exported client authentication error type.
		msg := err.Error()
		if strings.Contains(msg, "ssh: unable to authenticate") || strings.Contains(msg, "too many authentication failures") {
			return nil, fmt.Errorf("%w: %w", wire.ErrAuth, err)
		}
		return nil, err
	}
	client := xssh.NewClient(session, channels, requests)
	ch, reqs, err := client.OpenChannel("session", nil)
	if err != nil {
		client.Close()
		return nil, err
	}
	go xssh.DiscardRequests(reqs)
	go io.Copy(io.Discard, ch.Stderr())
	ok, err := ch.SendRequest("subsystem", true, xssh.Marshal(&subsystem{"sftp"}))
	if err != nil || !ok {
		client.Close()
		if err == nil {
			err = wire.ErrUnsupported
		}
		return nil, err
	}
	return &channel{Channel: ch, conn: client}, nil
}

type Auth func(user, password string, key crypto.PublicKey) bool

func Server(conn net.Conn, host crypto.Signer, attempts int, auth Auth) (io.ReadWriteCloser, error) {
	key, err := signer(host)
	if err != nil {
		return nil, err
	}
	cfg := &xssh.ServerConfig{
		Config: transport(), ServerVersion: version,
		MaxAuthTries: attempts, PublicKeyAuthAlgorithms: signatures(),
		PasswordCallback: func(c xssh.ConnMetadata, password []byte) (*xssh.Permissions, error) {
			if len(password) > 8192 || !auth(c.User(), string(password), nil) {
				return nil, wire.ErrAuth
			}
			return nil, nil
		},
		// A key probe is not proof of possession. Only the verified callback
		// may invoke application code or create an authenticated session.
		PublicKeyCallback: func(_ xssh.ConnMetadata, key xssh.PublicKey) (*xssh.Permissions, error) {
			_, err := plainKey(key)
			return nil, err
		},
		VerifiedPublicKeyCallback: func(c xssh.ConnMetadata, key xssh.PublicKey, _ *xssh.Permissions, _ string) (*xssh.Permissions, error) {
			pub, err := plainKey(key)
			if err != nil || !auth(c.User(), "", pub) {
				return nil, wire.ErrAuth
			}
			return nil, nil
		},
	}
	cfg.AddHostKey(key)
	session, channels, requests, err := xssh.NewServerConn(conn, cfg)
	if err != nil {
		return nil, err
	}
	go xssh.DiscardRequests(requests)
	for next := range channels {
		if next.ChannelType() != "session" || len(next.ExtraData()) != 0 {
			next.Reject(xssh.Prohibited, "only SFTP sessions are supported")
			continue
		}
		ch, reqs, err := next.Accept()
		if err != nil {
			session.Close()
			return nil, err
		}
		go rejectChannels(channels)
		go io.Copy(io.Discard, ch.Stderr())
		for req := range reqs {
			var sub subsystem
			ok := req.Type == "subsystem" && xssh.Unmarshal(req.Payload, &sub) == nil && sub.Name == "sftp"
			if err := req.Reply(ok, nil); err != nil {
				session.Close()
				return nil, err
			}
			if ok {
				go xssh.DiscardRequests(reqs)
				return &channel{Channel: ch, conn: session, server: true}, nil
			}
		}
		break
	}
	session.Close()
	return nil, io.EOF
}

func rejectChannels(channels <-chan xssh.NewChannel) {
	for ch := range channels {
		ch.Reject(xssh.Prohibited, "one session per connection")
	}
}

type channel struct {
	xssh.Channel
	conn   xssh.Conn
	server bool
}

func (c *channel) Close() error {
	if c.server {
		c.SendRequest("exit-status", false, xssh.Marshal(&struct{ Status uint32 }{0}))
	}
	c.Channel.Close()
	return c.conn.Close()
}
