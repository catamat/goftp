package server

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"

	"github.com/catamat/goftp/internal/wire"
)

var ErrQuota = errors.New("goftp: storage quota exceeded")

// Filesystem provides a per-user virtual root. Implementations must isolate
// paths, enforce creation and replacement restrictions atomically and support
// concurrent sessions. Paths are absolute, slash-separated virtual names.
type Filesystem interface {
	Stat(string) (Entry, error)
	List(string) ([]Entry, error)
	Open(string) (ReadFile, error)
	Begin(string, WriteOptions) (Upload, error)
	Mkdir(string) error
	Remove(string, bool) error
	Rename(from, to string, replace bool) error
}

type ReadFile interface {
	io.ReaderAt
	io.Closer
}

type Upload interface {
	io.WriterAt
	Commit() error
	Abort() error
}

type WriteOptions struct {
	Create, Overwrite, Append, Truncate, Exclusive bool
}

func (c *session) allow(p Permissions) bool { return c.user.Permissions&p == p }
func (c *session) stat(p string) (Entry, error) {
	if !c.allow(List) && !c.allow(Read) {
		return Entry{}, fs.ErrPermission
	}
	return c.fs.Stat(p)
}

func (c *session) list(p string) ([]Entry, error) {
	if !c.allow(List) {
		return nil, fs.ErrPermission
	}
	list, err := c.fs.List(p)
	if err != nil {
		return nil, err
	}
	for _, e := range list {
		if !wire.Name(e.Name) {
			return nil, fs.ErrInvalid
		}
	}
	return list, nil
}

func (c *session) open(p string) (ReadFile, Entry, error) {
	if !c.allow(Read) {
		return nil, Entry{}, fs.ErrPermission
	}
	e, err := c.fs.Stat(p)
	if err != nil {
		return nil, e, err
	}
	if !e.Mode.IsRegular() {
		return nil, e, fs.ErrInvalid
	}
	r, err := c.fs.Open(p)
	return r, e, err
}

func (c *session) upload(p string, opt WriteOptions) (Upload, int64, error) {
	if p == "/" || opt.Append && !c.allow(Append) {
		return nil, 0, fs.ErrPermission
	}
	opt.Create = opt.Create && c.allow(Write)
	opt.Overwrite = !opt.Exclusive && c.allow(Overwrite)
	if !opt.Create && !opt.Overwrite && !opt.Append {
		return nil, 0, fs.ErrPermission
	}
	var size int64
	if !opt.Truncate {
		e, err := c.fs.Stat(p)
		if err == nil {
			size = e.Size
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, 0, err
		}
	}
	f, err := c.fs.Begin(p, opt)
	return f, size, err
}

func (c *session) change(op, p, to string, replace bool) error {
	if p == "/" || to == "/" {
		return fs.ErrPermission
	}
	var kind EventType
	var err error
	switch op {
	case "mkdir":
		if !c.allow(Mkdir) {
			return fs.ErrPermission
		}
		err = c.fs.Mkdir(p)
		kind = FileCreated
	case "remove", "rmdir":
		if !c.allow(Delete) {
			return fs.ErrPermission
		}
		err = c.fs.Remove(p, op == "rmdir")
		kind = FileDeleted
	case "rename":
		if !c.allow(Rename) {
			return fs.ErrPermission
		}
		err = c.fs.Rename(p, to, replace && c.allow(Overwrite))
		p = to
		kind = FileRenamed
	default:
		return wire.ErrUnsupported
	}
	if err == nil {
		c.emit(kind, Transfer{}, p)
	}
	return err
}

const tempPrefix = ".goftp-stage-"

type disk struct {
	*os.Root
	s     *Server
	quota int64
}

func newDisk(s *Server, root string, quota int64) (*disk, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	name, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, err
	}
	r, err := os.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	return &disk{r, s, quota}, nil
}

// os.Root provides the confinement boundary. Hide temporary uploads and
// exclude symbolic links and special files from the local driver.
func (d *disk) local(p string) (string, error) {
	if p == "/" {
		return ".", nil
	}
	rel := strings.TrimPrefix(p, "/")
	name, err := filepath.Localize(rel)
	if err != nil || !fs.ValidPath(rel) || rel == "." {
		return "", fs.ErrInvalid
	}
	var part string
	for segment := range strings.SplitSeq(rel, "/") {
		if strings.HasPrefix(strings.ToLower(segment), tempPrefix) || strings.ContainsAny(segment, "\\:\x00\r\n") {
			return "", fs.ErrPermission
		}
		part = filepath.Join(part, segment)
		info, err := d.Lstat(part)
		if errors.Is(err, fs.ErrNotExist) && part == name {
			break
		}
		if err != nil {
			return "", err
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return "", fs.ErrPermission
		}
	}
	return name, nil
}

func (d *disk) Stat(p string) (Entry, error) {
	n, err := d.local(p)
	if err != nil {
		return Entry{}, err
	}
	info, err := d.Root.Stat(n)
	if err != nil {
		return Entry{}, err
	}
	e := wire.FromInfo(info)
	e.Name = path.Base(p)
	return e, nil
}

func (d *disk) List(p string) ([]Entry, error) {
	n, err := d.local(p)
	if err != nil {
		return nil, err
	}
	entries, err := fs.ReadDir(d.FS(), filepath.ToSlash(n))
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(entries))
	for _, entry := range entries {
		if strings.HasPrefix(strings.ToLower(entry.Name()), tempPrefix) || !wire.Name(entry.Name()) || strings.Contains(entry.Name(), ":") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return nil, err
		}
		if info.IsDir() || info.Mode().IsRegular() {
			out = append(out, wire.FromInfo(info))
		}
	}
	return out, nil
}

func (d *disk) Open(p string) (ReadFile, error) {
	n, err := d.local(p)
	if err != nil {
		return nil, err
	}
	return d.Root.Open(n)
}

func (d *disk) Mkdir(p string) error {
	n, err := d.local(p)
	if err != nil {
		return err
	}
	return d.Root.Mkdir(n, 0750)
}

func (d *disk) Remove(p string, dir bool) error {
	d.s.storageMu.Lock()
	defer d.s.storageMu.Unlock()
	n, err := d.local(p)
	if err != nil {
		return err
	}
	info, err := d.Lstat(n)
	if err != nil {
		return err
	}
	if dir != info.IsDir() || d.busy(n) {
		return fs.ErrPermission
	}
	return d.Root.Remove(n)
}

func (d *disk) Rename(from, to string, replace bool) error {
	d.s.storageMu.Lock()
	defer d.s.storageMu.Unlock()
	a, err := d.local(from)
	if err != nil {
		return err
	}
	b, err := d.local(to)
	if err != nil {
		return err
	}
	if d.busy(a) || d.busy(b) {
		return fs.ErrPermission
	}
	if !replace {
		if _, err = d.Lstat(b); err == nil {
			return fs.ErrExist
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return d.Root.Rename(a, b)
}

type uploadKey struct{ root, name string }

func (d *disk) busy(p string) bool {
	for key := range d.s.reservations {
		if key.root == d.Name() && (key.name == p || strings.HasPrefix(key.name, p+string(os.PathSeparator))) {
			return true
		}
	}
	return false
}

type staged struct {
	disk                  *disk
	key                   uploadKey
	f                     *os.File
	original              os.FileInfo
	temp                  string
	size, base, available int64
	appendOnly, overwrite bool
	mu                    sync.Mutex
}

func (d *disk) Begin(p string, opt WriteOptions) (Upload, error) {
	u, err := d.reserve(p, opt)
	if err != nil {
		return nil, err
	}
	if !opt.Truncate && u.original != nil {
		src, e := d.Root.Open(u.key.name)
		if e == nil {
			_, e = io.CopyN(u.f, src, u.base)
			src.Close()
		}
		if e != nil {
			u.Abort()
			return nil, e
		}
		u.size = u.base
	}
	return u, nil
}

func (d *disk) reserve(p string, opt WriteOptions) (*staged, error) {
	d.s.storageMu.Lock()
	defer d.s.storageMu.Unlock()
	n, err := d.local(p)
	if err != nil {
		return nil, err
	}
	if d.busy(n) {
		return nil, fs.ErrExist
	}
	u := &staged{disk: d, key: uploadKey{d.Name(), n}, appendOnly: opt.Append, overwrite: opt.Overwrite && !opt.Exclusive}
	info, err := d.Lstat(n)
	if err == nil {
		if opt.Exclusive {
			return nil, fs.ErrExist
		}
		if !info.Mode().IsRegular() || !opt.Overwrite && !opt.Append {
			return nil, fs.ErrPermission
		}
		u.original = info
		u.base = info.Size()
	} else if !errors.Is(err, fs.ErrNotExist) || !opt.Create {
		return nil, err
	}
	if d.quota > 0 {
		used, err := d.used()
		if err != nil {
			return nil, err
		}
		u.available = d.quota - used
	}
	u.temp = filepath.Join(filepath.Dir(n), tempPrefix+rand.Text())
	u.f, err = d.OpenFile(u.temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	d.s.reservations[u.key] = 0
	return u, nil
}

func (d *disk) used() (int64, error) {
	var used int64
	err := fs.WalkDir(d.FS(), ".", func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() || strings.HasPrefix(e.Name(), tempPrefix) {
			return nil
		}
		info, err := e.Info()
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			used += info.Size()
		}
		return nil
	})
	return used, err
}

func (u *staged) WriteAt(b []byte, off int64) (int, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.f == nil {
		return 0, fs.ErrClosed
	}
	if u.appendOnly {
		off = u.size
	}
	if off < 0 || off > math.MaxInt64-int64(len(b)) {
		return 0, fs.ErrInvalid
	}
	end := off + int64(len(b))
	if end > u.size && u.disk.quota > 0 {
		s := u.disk.s
		s.storageMu.Lock()
		growth := max(int64(0), end-u.base)
		available := u.available
		for k, n := range s.reservations {
			if k != u.key && k.root == u.key.root {
				available -= n
			}
		}
		if growth > available {
			s.storageMu.Unlock()
			return 0, ErrQuota
		}
		s.reservations[u.key] = growth
		s.storageMu.Unlock()
	}
	n, err := u.f.WriteAt(b, off)
	if err == nil {
		u.size = max(u.size, end)
	}
	return n, err
}

func (u *staged) Abort() error  { return u.finish(false) }
func (u *staged) Commit() error { return u.finish(true) }
func (u *staged) finish(commit bool) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.f == nil {
		return fs.ErrClosed
	}
	err := u.f.Close()
	u.f = nil
	d := u.disk
	d.s.storageMu.Lock()
	defer d.s.storageMu.Unlock()
	defer delete(d.s.reservations, u.key)
	defer d.Root.Remove(u.temp)
	if !commit || err != nil {
		return err
	}
	if d.quota > 0 {
		used, err := d.used()
		if err != nil {
			return err
		}
		if u.size > d.quota-used+u.base {
			return ErrQuota
		}
	}
	n := u.key.name
	if u.original == nil {
		// Link publishes only if absent. A check followed by Rename can
		// overwrite a concurrent local writer, so it requires overwrite access.
		if err = d.Root.Link(u.temp, n); err == nil || !u.overwrite || errors.Is(err, fs.ErrExist) {
			return err
		}
		if _, check := d.Lstat(n); !errors.Is(check, fs.ErrNotExist) {
			return err
		}
	} else {
		now, err := d.Lstat(n)
		if err != nil {
			return err
		}
		if !os.SameFile(now, u.original) || now.Size() != u.base || !now.ModTime().Equal(u.original.ModTime()) {
			return fmt.Errorf("goftp: target changed during upload")
		}
	}
	return d.Root.Rename(u.temp, n)
}
