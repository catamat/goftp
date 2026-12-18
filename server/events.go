package server

import (
	"cmp"
	"slices"
	"time"

	"github.com/catamat/goftp/internal/transfer"
)

type EventType string

const (
	Connected            EventType = "connected"
	Authenticated        EventType = "authenticated"
	AuthenticationFailed EventType = "authentication_failed"
	Disconnected         EventType = "disconnected"
	TransferStarted      EventType = "transfer_started"
	TransferProgress     EventType = "transfer_progress"
	TransferCompleted    EventType = "transfer_completed"
	TransferFailed       EventType = "transfer_failed"
	FileCreated          EventType = "file_created"
	FileDeleted          EventType = "file_deleted"
	FileRenamed          EventType = "file_renamed"
)

type Session struct {
	ID                       uint64
	Protocol                 Protocol
	Username, IP, RemoteAddr string
	ConnectedAt              time.Time
}

type Transfer struct {
	ID, SessionID uint64
	Upload        bool
	Progress
}

type Event struct {
	Type     EventType
	Session  Session
	Transfer Transfer
	Path     string
}

func (s *Server) Sessions() []Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Session
	for _, c := range s.sessions {
		out = append(out, c.info)
	}
	slices.SortFunc(out, func(a, b Session) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

func (s *Server) Transfers() []Transfer {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Transfer
	for _, c := range s.sessions {
		for _, tr := range c.transfers {
			out = append(out, tr)
		}
	}
	slices.SortFunc(out, func(a, b Transfer) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

func (c *session) emit(kind EventType, tr Transfer, p string) {
	cfg := &c.server.cfg
	if cfg.Logger != nil && kind != TransferProgress {
		cfg.Logger.Debug("goftp server", "event", kind, "session", c.info.ID, "protocol", c.info.Protocol, "peer", c.info.RemoteAddr, "bytes", tr.Transferred)
	}
	if cfg.OnEvent != nil {
		cfg.OnEvent(Event{Type: kind, Session: c.info, Transfer: tr, Path: p})
	}
}

type active struct {
	*transfer.Meter
	c  *session
	tr Transfer
}

func (c *session) begin(p string, upload bool, offset, size int64) *active {
	s := c.server
	s.mu.Lock()
	s.next++
	a := &active{c: c, tr: Transfer{ID: s.next, SessionID: c.info.ID, Upload: upload}}
	a.Meter = transfer.New(c.ctx, p, offset, size, s.cfg.BandwidthLimit, func(progress Progress) {
		a.tr.Progress = progress
		s.mu.Lock()
		c.transfers[a.tr.ID] = a.tr
		s.mu.Unlock()
		c.emit(TransferProgress, a.tr, p)
	})
	a.tr.Progress = a.Meter.Progress
	c.transfers[a.tr.ID] = a.tr
	s.mu.Unlock()
	c.emit(TransferStarted, a.tr, p)
	return a
}

func (a *active) finish(err error) {
	a.Emit()
	s := a.c.server
	s.mu.Lock()
	delete(a.c.transfers, a.tr.ID)
	s.mu.Unlock()
	kind := TransferCompleted
	if err != nil {
		kind = TransferFailed
	}
	a.c.emit(kind, a.tr, a.Path)
}

func (c *session) drained() bool {
	s := c.server
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed && len(c.transfers) == 0
}
