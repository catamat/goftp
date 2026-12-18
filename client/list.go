package client

import (
	"bufio"
	"errors"
	"io/fs"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/catamat/goftp/internal/wire"
)

func (f *ftpConn) list(p string) ([]Entry, error) {
	machine := f.features().MLSD
	for {
		cmd := "LIST "
		parse := parseList
		if machine {
			cmd = "MLSD "
			parse = parseMLSD
		}
		var out []Entry
		err := f.data(cmd+p, 0, func(c net.Conn) error {
			scanner := bufio.NewScanner(c)
			for scanner.Scan() {
				line := scanner.Text()
				if line == "" || !machine && strings.HasPrefix(line, "total ") {
					continue
				}
				e, err := parse(line)
				if err != nil {
					return err
				}
				if e.Name == "." || e.Name == ".." {
					continue
				}
				if !wire.Name(e.Name) {
					return wire.ErrProtocol
				}
				out = append(out, e)
			}
			return scanner.Err()
		})
		if machine && errors.Is(err, ErrUnsupported) {
			machine = false
			continue
		}
		if err != nil {
			return nil, err
		}
		return out, nil
	}
}

func parseMLSD(line string) (Entry, error) {
	facts, name, ok := strings.Cut(line, " ")
	if !ok {
		return Entry{}, wire.ErrProtocol
	}
	e := Entry{Name: name, Mode: 0644}
	found := false
	for field := range strings.SplitSeq(facts, ";") {
		key, v, _ := strings.Cut(field, "=")
		switch strings.ToLower(key) {
		case "type":
			found = true
			switch strings.ToLower(v) {
			case "dir":
				e.Mode |= fs.ModeDir
			case "pdir":
				e.Name = ".."
				e.Mode |= fs.ModeDir
			case "cdir":
				e.Name = "."
				e.Mode |= fs.ModeDir
			case "file":
			default:
				e.Mode |= fs.ModeIrregular
			}
		case "size":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				return Entry{}, wire.ErrProtocol
			}
			e.Size = n
		case "modify":
			e.ModTime, _ = time.Parse("20060102150405", v)
		case "unix.mode":
			if n, err := strconv.ParseUint(v, 8, 32); err == nil {
				e.Mode = e.Mode.Type() | fs.FileMode(n).Perm()
			}
		}
	}
	if !found {
		return Entry{}, wire.ErrProtocol
	}
	return e, nil
}

func parseList(line string) (Entry, error) {
	var e Entry
	field := func() string {
		line = strings.TrimLeft(line, " \t")
		i := strings.IndexAny(line, " \t")
		if i < 0 {
			v := line
			line = ""
			return v
		}
		v := line[:i]
		line = line[i+1:]
		return v
	}
	mode := field()
	if len(mode) == 8 && mode[2] == '-' || len(mode) == 10 && mode[2] == '-' {
		stamp := mode + " " + field()
		size := field()
		layout := "01-02-06 03:04PM"
		if len(mode) == 10 {
			layout = "01-02-2006 03:04PM"
		}
		e.ModTime, _ = time.Parse(layout, strings.ToUpper(stamp))
		e.Name = strings.TrimLeft(line, " \t")
		if strings.EqualFold(size, "<DIR>") {
			e.Mode = fs.ModeDir | 0755
		} else {
			n, err := strconv.ParseInt(size, 10, 64)
			if err != nil || n < 0 {
				return e, wire.ErrProtocol
			}
			e.Size = n
			e.Mode = 0644
		}
		return e, nil
	}
	if len(mode) < 10 {
		return e, wire.ErrProtocol
	}
	for i, s := range mode[1:10] {
		if s != '-' {
			e.Mode |= 1 << (8 - i)
		}
	}
	switch mode[0] {
	case 'd':
		e.Mode |= fs.ModeDir
	case 'l':
		e.Mode |= fs.ModeSymlink
	case '-':
	default:
		e.Mode |= fs.ModeIrregular
	}
	field()
	field()
	field()
	n, err := strconv.ParseInt(field(), 10, 64)
	if err != nil || n < 0 {
		return e, wire.ErrProtocol
	}
	e.Size = n
	month, day, y := field(), field(), field()
	stamp := month + " " + day + " " + y
	if strings.Contains(y, ":") {
		now := time.Now().UTC()
		e.ModTime, _ = time.Parse("Jan 2 15:04 2006", stamp+" "+strconv.Itoa(now.Year()))
		if e.ModTime.After(now.Add(24 * time.Hour)) {
			e.ModTime = e.ModTime.AddDate(-1, 0, 0)
		}
	} else {
		e.ModTime, _ = time.Parse("Jan 2 2006", stamp)
	}
	e.Name = line
	if e.Mode&fs.ModeSymlink != 0 {
		e.Name, _, _ = strings.Cut(e.Name, " -> ")
	}
	return e, nil
}
