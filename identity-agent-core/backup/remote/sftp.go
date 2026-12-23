package remote

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"identity-agent-core/internal/boundedread"
)

type sftpBackend struct {
	host      string
	basePath  string
	sshConfig *ssh.ClientConfig
}

func NewSFTPBackend(dest DestinationConfig, creds CredentialSecrets) (Backend, error) {
	raw := dest.RemoteURL
	if raw == "" {
		raw = dest.Endpoint
	}
	if raw == "" {
		return nil, fmt.Errorf("sftp destination requires remote_url")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid sftp url: %w", err)
	}
	if u.Scheme != "sftp" {
		return nil, fmt.Errorf("sftp url must use sftp:// scheme")
	}
	if creds.Username == "" {
		return nil, fmt.Errorf("sftp destination requires username")
	}
	auth := []ssh.AuthMethod{}
	if creds.Password != "" {
		auth = append(auth, ssh.Password(creds.Password))
	}
	if creds.SecretKey != "" {
		signer, err := ssh.ParsePrivateKey([]byte(creds.SecretKey))
		if err != nil {
			return nil, fmt.Errorf("invalid sftp private key: %w", err)
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	if len(auth) == 0 {
		return nil, fmt.Errorf("sftp destination requires password or secret_key")
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		host += ":22"
	}
	return &sftpBackend{
		host:     host,
		basePath: strings.TrimRight(u.Path, "/"),
		sshConfig: &ssh.ClientConfig{
			User:            creds.Username,
			Auth:            auth,
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), // user-managed NAS; pin in future
			Timeout:         30 * time.Second,
		},
	}, nil
}

func (b *sftpBackend) withClient(fn func(*sftp.Client) error) error {
	// A connection that is given up when it stands still
	// (a_store_that_stands_still_is_given_up.go).
	line, err := dialAStore(b.host)
	if err != nil {
		return err
	}
	defer line.Close()
	sc, chans, reqs, err := ssh.NewClientConn(line, b.host, b.sshConfig)
	if err != nil {
		return err
	}
	conn := ssh.NewClient(sc, chans, reqs)
	defer conn.Close()
	client, err := sftp.NewClient(conn)
	if err != nil {
		return err
	}
	defer client.Close()
	return fn(client)
}

// Push writes the archive under a name no archive has, and gives it its own
// name when all of it is there (an_archive_has_its_name_once_it_is_whole.go).
func (b *sftpBackend) Push(ctx context.Context, objectKey string, archive Archive) error {
	_ = ctx
	full := b.fullPath(objectKey)
	return b.withClient(func(c *sftp.Client) error {
		dir := path.Dir(full)
		if err := c.MkdirAll(dir); err != nil {
			return err
		}
		// What an earlier run left unfinished here.
		if entries, err := c.ReadDir(dir); err == nil {
			for _, e := range entries {
				if !e.IsDir() && isStillArriving(e.Name()) {
					_ = c.Remove(path.Join(dir, e.Name()))
				}
			}
		}
		arriving := whileItArrives(full)
		f, err := c.Create(arriving)
		if err != nil {
			return err
		}
		err = copyTheArchive(f, archive)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			// One rename where the server has it, which also replaces an
			// archive of that name; the plain one where it has not.
			if err = c.PosixRename(arriving, full); err != nil {
				_ = c.Remove(full)
				err = c.Rename(arriving, full)
			}
		}
		if err != nil {
			_ = c.Remove(arriving)
		}
		return err
	})
}

func (b *sftpBackend) Pull(ctx context.Context, objectKey string) ([]byte, error) {
	_ = ctx
	full := b.fullPath(objectKey)
	var out []byte
	err := b.withClient(func(c *sftp.Client) error {
		f, err := c.Open(full)
		if err != nil {
			return err
		}
		defer f.Close()
		out, err = boundedread.All(f, boundedread.Archive)
		return err
	})
	return out, err
}

func (b *sftpBackend) List(ctx context.Context, prefix string) ([]string, error) {
	_ = ctx
	dir := b.fullPath(prefix)
	var keys []string
	err := b.withClient(func(c *sftp.Client) error {
		w := c.Walk(dir)
		for w.Step() {
			if w.Err() != nil {
				return w.Err()
			}
			if w.Stat().IsDir() {
				continue
			}
			name := w.Path()
			if strings.HasSuffix(name, ".iab") {
				rel := strings.TrimPrefix(name, b.basePath+"/")
				keys = append(keys, strings.TrimLeft(rel, "/"))
			}
		}
		return nil
	})
	return keys, err
}

func (b *sftpBackend) fullPath(objectKey string) string {
	if b.basePath == "" || b.basePath == "/" {
		return "/" + strings.TrimLeft(objectKey, "/")
	}
	return path.Join(b.basePath, objectKey)
}

// Ensure net package used for build tag compatibility.
var _ = net.Dial
var _ = os.ErrNotExist
