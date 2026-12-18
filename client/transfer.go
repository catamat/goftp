package client

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/catamat/goftp/internal/transfer"
	"github.com/catamat/goftp/internal/wire"
)

// TransferOptions is optional. Resume uses a persistent .goftp-part file.
// Offset applies only to Read and Write. Verify checks SHA-256 end to end.
// Direct uploads skip the temporary remote name for restricted destinations.
type TransferOptions struct {
	Progress               func(Progress)
	BandwidthLimit         int64
	Offset                 int64
	Resume, Direct, Verify bool
	ExpectedSHA256         string
	MaxRetries             int
}

func (c *Client) options(opts []TransferOptions) (TransferOptions, error) {
	var o TransferOptions
	if len(opts) > 1 {
		return o, fs.ErrInvalid
	}
	if len(opts) > 0 {
		o = opts[0]
	}
	if o.BandwidthLimit < 0 || o.Offset < 0 || o.MaxRetries < 0 || o.MaxRetries > 10 || o.Direct && (o.Resume || o.MaxRetries != 0) {
		return o, fs.ErrInvalid
	}
	if o.BandwidthLimit == 0 {
		o.BandwidthLimit = c.cfg.BandwidthLimit
	}
	if o.ExpectedSHA256 != "" {
		b, err := hex.DecodeString(o.ExpectedSHA256)
		if err != nil || len(b) != 32 {
			return o, fs.ErrInvalid
		}
		o.ExpectedSHA256 = strings.ToLower(o.ExpectedSHA256)
	}
	return o, nil
}

type measuredReader struct {
	r io.Reader
	m *transfer.Meter
}

func (r measuredReader) Read(b []byte) (int, error) {
	if err := r.m.Context.Err(); err != nil {
		return 0, err
	}
	n, err := r.r.Read(b)
	if e := r.m.Add(n); e != nil {
		return 0, e
	}
	return n, err
}

func (c *Client) stream(ctx context.Context, p string, w io.Writer, r io.Reader, appendMode bool, o TransferOptions, total int64) error {
	p, err := remote(p)
	if err != nil || p == "/" {
		return fs.ErrInvalid
	}
	return c.run(ctx, func(s *session) error {
		m := transfer.New(s.ctx, p, o.Offset, total, o.BandwidthLimit, o.Progress)
		defer m.Emit()
		var err error
		if w != nil {
			err = s.get(p, transfer.Writer{W: w, M: m}, o.Offset)
		} else {
			err = s.put(p, measuredReader{r, m}, o.Offset, appendMode)
		}
		if err == nil && total >= 0 && m.Transferred != total {
			return ErrIntegrity
		}
		return err
	})
}

func (c *Client) raw(ctx context.Context, p string, w io.Writer, r io.Reader, app bool, opts []TransferOptions) error {
	o, err := c.options(opts)
	if err != nil || o.Resume || o.MaxRetries != 0 || o.Direct || o.Verify || o.ExpectedSHA256 != "" || app && o.Offset > 0 {
		return fs.ErrInvalid
	}
	return c.stream(ctx, p, w, r, app, o, -1)
}

// Read streams a remote file into dst. Offset is a remote byte position.
func (c *Client) Read(ctx context.Context, p string, dst io.Writer, opts ...TransferOptions) error {
	if dst == nil {
		return fs.ErrInvalid
	}
	return c.raw(ctx, p, dst, nil, false, opts)
}

// Write streams src directly to a remote file.
func (c *Client) Write(ctx context.Context, p string, src io.Reader, opts ...TransferOptions) error {
	if src == nil {
		return fs.ErrInvalid
	}
	return c.raw(ctx, p, nil, src, false, opts)
}

func (c *Client) Append(ctx context.Context, p string, src io.Reader, opts ...TransferOptions) error {
	if src == nil {
		return fs.ErrInvalid
	}
	return c.raw(ctx, p, nil, src, true, opts)
}

// SHA256 requests a remote hash where available, otherwise hashes the stream.
func (c *Client) SHA256(ctx context.Context, p string) (string, error) {
	p, err := remote(p)
	if err != nil {
		return "", err
	}
	if c.caps.SHA256 {
		var digest string
		err = c.run(ctx, func(s *session) error { var err error; digest, err = s.checksum(p); return err })
		if err == nil {
			if _, e := hex.DecodeString(digest); e != nil {
				return "", wire.ErrProtocol
			}
			return digest, nil
		}
		if !errors.Is(err, ErrUnsupported) {
			return "", err
		}
	}
	h := sha256.New()
	if err = c.Read(ctx, p, h); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func retry(ctx context.Context, n int, fn func() error) error {
	for i := 0; ; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := fn()
		var ne net.Error
		if i >= n || err == nil || !errors.As(err, &ne) && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond << min(i, 4)):
		}
	}
}

func partial(name string, resume bool) string {
	if resume {
		return name + ".goftp-part"
	}
	return name + ".goftp-part-" + rand.Text()
}

func prefixHash(ctx context.Context, f *os.File, n int64) (hash.Hash, error) {
	h := sha256.New()
	m := transfer.New(ctx, "", 0, n, 0, nil)
	if _, err := io.CopyN(transfer.Writer{W: h, M: m}, io.NewSectionReader(f, 0, n), n); err != nil {
		return nil, err
	}
	return h, nil
}

// Download writes to a sibling temporary file and renames it on success.
func (c *Client) Download(ctx context.Context, src, dst string, opts ...TransferOptions) error {
	root, err := os.OpenRoot(filepath.Dir(dst))
	if err != nil {
		return err
	}
	defer root.Close()
	return c.download(ctx, src, root, filepath.Base(dst), opts)
}

func (c *Client) download(ctx context.Context, src string, root *os.Root, dst string, opts []TransferOptions) error {
	o, err := c.options(opts)
	if err != nil || o.Offset != 0 || o.Direct {
		return fs.ErrInvalid
	}
	e, err := c.Stat(ctx, src)
	if err != nil {
		return err
	}
	if !e.Mode.IsRegular() || e.Size < 0 {
		return fs.ErrInvalid
	}
	tmp := partial(dst, o.Resume)
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if errors.Is(err, fs.ErrExist) && o.Resume {
		old, err := root.Lstat(tmp)
		if err != nil {
			return err
		}
		if !old.Mode().IsRegular() {
			return fs.ErrInvalid
		}
		opened, err := root.OpenFile(tmp, os.O_RDWR, 0)
		if err != nil {
			return err
		}
		now, err := opened.Stat()
		if err != nil || !os.SameFile(now, old) {
			opened.Close()
			return fs.ErrInvalid
		}
		f = opened
	} else if err != nil {
		return err
	}
	if !o.Resume {
		defer root.Remove(tmp)
	}
	defer f.Close()
	err = retry(ctx, o.MaxRetries, func() error {
		off, err := f.Seek(0, io.SeekEnd)
		if err != nil {
			return err
		}
		if off > e.Size {
			return ErrIntegrity
		}
		var dst io.Writer = f
		var h hash.Hash
		if off > 0 || o.Verify || o.ExpectedSHA256 != "" {
			h, err = prefixHash(ctx, f, off)
			if err != nil {
				return err
			}
			dst = io.MultiWriter(f, h)
		}
		o.Offset = off
		if off < e.Size || e.Size == 0 {
			if err = c.stream(ctx, src, dst, nil, false, o, e.Size); err != nil {
				return err
			}
		}
		if h != nil {
			want := o.ExpectedSHA256
			if want == "" {
				want, err = c.SHA256(ctx, src)
				if err != nil {
					return err
				}
			}
			if hex.EncodeToString(h.Sum(nil)) != want {
				return ErrIntegrity
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	after, err := c.Stat(ctx, src)
	if err != nil {
		return err
	}
	if after.Size != e.Size || !after.ModTime.Equal(e.ModTime) {
		return ErrIntegrity
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return root.Rename(tmp, dst)
}

// Upload stages the remote file and checks its length before publishing it.
// Direct mode requires only permission to write to the destination.
func (c *Client) Upload(ctx context.Context, src, dst string, opts ...TransferOptions) error {
	o, err := c.options(opts)
	if err != nil || o.Offset != 0 {
		return fs.ErrInvalid
	}
	dst, err = remote(dst)
	if err != nil || dst == "/" {
		return fs.ErrInvalid
	}
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return err
	}
	if !before.Mode().IsRegular() {
		return fs.ErrInvalid
	}
	tmp := dst
	if !o.Direct {
		tmp = partial(dst, o.Resume)
	}
	err = retry(ctx, o.MaxRetries, func() error {
		var off int64
		if o.Resume {
			part, err := c.Stat(ctx, tmp)
			if err == nil {
				if !part.Mode.IsRegular() || part.Size > before.Size() {
					return ErrIntegrity
				}
				off = part.Size
			} else if !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
		if _, err := f.Seek(off, io.SeekStart); err != nil {
			return err
		}
		var src io.Reader = f
		var h hash.Hash
		if off > 0 || o.Verify || o.ExpectedSHA256 != "" {
			h, err = prefixHash(ctx, f, off)
			if err != nil {
				return err
			}
			src = io.TeeReader(f, h)
		}
		o.Offset = off
		if off < before.Size() || before.Size() == 0 {
			if err := c.stream(ctx, tmp, nil, src, false, o, before.Size()); err != nil {
				return err
			}
		}
		after, err := f.Stat()
		if err != nil {
			return err
		}
		if after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
			return ErrIntegrity
		}
		if !o.Direct {
			e, err := c.Stat(ctx, tmp)
			if err != nil {
				return err
			}
			if e.Size != before.Size() {
				return ErrIntegrity
			}
		}
		if h != nil {
			sum := hex.EncodeToString(h.Sum(nil))
			if o.ExpectedSHA256 != "" && o.ExpectedSHA256 != sum {
				return ErrIntegrity
			}
			digest, err := c.SHA256(ctx, tmp)
			if err != nil {
				return err
			}
			if digest != sum {
				return ErrIntegrity
			}
		}
		return nil
	})
	if err == nil && !o.Direct {
		err = c.Rename(ctx, tmp, dst)
	}
	if err != nil && !o.Resume && !o.Direct {
		cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = c.mutate(cleanup, "remove", tmp, "")
	}
	return err
}

// Directory operations never follow symbolic links. Files are transferred by
// at most MaxConnections workers. Progress callbacks may run concurrently.
func (c *Client) directory(ctx context.Context, discover func(context.Context, func(func(context.Context) error) error) error) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var wg sync.WaitGroup
	queue := make(chan func(context.Context) error)
	for range c.cfg.MaxConnections {
		wg.Go(func() {
			for job := range queue {
				if err := job(ctx); err != nil {
					cancel(err)
					return
				}
			}
		})
	}
	err := discover(ctx, func(job func(context.Context) error) error {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case queue <- job:
			return nil
		}
	})
	if err != nil {
		cancel(err)
	}
	close(queue)
	wg.Wait()
	return context.Cause(ctx)
}

func (c *Client) UploadDir(ctx context.Context, src, dst string, opts ...TransferOptions) error {
	dst, err := remote(dst)
	if err != nil {
		return err
	}
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fs.ErrInvalid
	}
	return c.directory(ctx, func(ctx context.Context, schedule func(func(context.Context) error) error) error {
		return filepath.WalkDir(src, func(name string, e fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(src, name)
			if err != nil {
				return err
			}
			p := path.Join(dst, filepath.ToSlash(rel))
			if e.IsDir() {
				return c.MkdirAll(ctx, p)
			}
			if !e.Type().IsRegular() {
				return fmt.Errorf("goftp: refusing special file %q", name)
			}
			return schedule(func(ctx context.Context) error { return c.Upload(ctx, name, p, opts...) })
		})
	})
}

func (c *Client) DownloadDir(ctx context.Context, src, dst string, opts ...TransferOptions) error {
	src, err := remote(src)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(dst, 0750); err != nil {
		return err
	}
	root, err := os.OpenRoot(dst)
	if err != nil {
		return err
	}
	defer root.Close()
	return c.directory(ctx, func(ctx context.Context, schedule func(func(context.Context) error) error) error {
		return c.Walk(ctx, src, func(p string, e Entry) error {
			if p == src {
				if !e.IsDir() {
					return fs.ErrInvalid
				}
				return nil
			}
			rel := strings.TrimPrefix(strings.TrimPrefix(p, src), "/")
			local, err := filepath.Localize(rel)
			if err != nil {
				return err
			}
			if e.IsDir() {
				return root.MkdirAll(local, 0750)
			}
			if !e.Mode.IsRegular() {
				return fs.ErrInvalid
			}
			return schedule(func(ctx context.Context) error { return c.download(ctx, p, root, local, opts) })
		})
	})
}
