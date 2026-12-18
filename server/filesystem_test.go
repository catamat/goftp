package server

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestStaging(t *testing.T) {
	base := t.TempDir()
	srv, err := New(Config{Protocol: FTP, Root: base, Users: []User{{Username: "user", Password: "test", Permissions: ReadWrite}}})
	if err != nil {
		t.Fatal(err)
	}
	disk, err := newDisk(srv, base, 12)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	create := WriteOptions{Create: true, Truncate: true}
	first, err := disk.Begin("/first", create)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = first.WriteAt([]byte("original"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err = disk.Begin("/first", create); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("concurrent write %v", err)
	}
	if files, err := disk.List("/"); err != nil || len(files) != 0 {
		t.Fatalf("stage visible: %v %v", files, err)
	}
	second, err := disk.Begin("/second", create)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = second.WriteAt([]byte("12345"), 0); !errors.Is(err, ErrQuota) {
		t.Fatalf("quota %v", err)
	}
	if err = second.Abort(); err != nil {
		t.Fatal(err)
	}
	if err = first.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err = disk.Begin("/first", create); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("unprivileged overwrite: %v", err)
	}
	replace, err := disk.Begin("/first", WriteOptions{Overwrite: true, Truncate: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = replace.WriteAt([]byte("replace"), 0); err != nil {
		t.Fatal(err)
	}
	if err = replace.Abort(); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(base, "first")); err != nil || string(b) != "original" {
		t.Fatal(err, string(b))
	}
	if files, err := os.ReadDir(base); err != nil || len(files) != 1 {
		t.Fatalf("staging files left behind %v %v", files, err)
	}
}

func TestUploadOnlyConcurrentLocalCreate(t *testing.T) {
	base := t.TempDir()
	srv, err := New(Config{Protocol: FTP, Root: base, Users: []User{{Username: "user", Password: "test", Permissions: UploadOnly}}})
	if err != nil {
		t.Fatal(err)
	}
	disk, err := newDisk(srv, base, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	u, err := disk.Begin("/delivery", WriteOptions{Create: true, Truncate: true})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Abort()
	target := filepath.Join(base, "delivery")
	if err := os.WriteFile(target, []byte("local"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := u.Commit(); err == nil {
		t.Fatal("published upload over a locally created file")
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "local" {
		t.Fatalf("local file changed: %q, %v", data, err)
	}
}

func TestRefuseInvalidConfig(t *testing.T) {
	user := User{Username: "user", Password: "test", Root: t.TempDir()}
	for _, cfg := range []Config{
		{Protocol: FTP},
		{Protocol: SFTP, Users: []User{user}},
		{Protocol: FTPS, Users: []User{user}},
		{Protocol: FTPSImplicit, Users: []User{user}},
		{Protocol: FTP, Users: []User{user, user}},
		{Protocol: FTP, Users: []User{user}, PassivePortMin: 52000, PassivePortMax: 51000},
		{Protocol: FTP, Users: []User{user}, MaxAuthAttempts: -1},
	} {
		if _, err := New(cfg); err == nil {
			t.Fatalf("accepted invalid %s configuration", cfg.Protocol)
		}
	}
}
