package terminal

import (
	"context"
	"fmt"
	"sync"

	"github.com/komari-monitor/komari-agent/core/capability"
)

// Terminal 接口定义平台特定的终端操作
type Terminal interface {
	Close() error
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	Resize(cols, rows int) error
	Wait() error
}

// terminalImpl 封装终端和平台特定逻辑
type terminalImpl struct {
	shell      string
	workingDir string
	term       Terminal
}

// Session exposes the platform PTY to transport-neutral clients.
type Session struct {
	term      Terminal
	allowed   func() (bool, string)
	cancel    context.CancelFunc
	closeOnce sync.Once
}

// OpenSessionAs requires the selected identity; failure never falls back to the Agent.
func OpenSessionAs(cols, rows int, username, shell, directory string) (*Session, error) {
	rootAllowed, _ := capability.RootExecutionAllowed()
	// Keep the authorization requirement tied to the policy used at creation:
	// an existing PTY cannot be switched back to no_new_privs from here.
	allowed := func() (bool, string) {
		if ok, reason := capability.WebSSHAccountAllowed(username); !ok || !rootAllowed {
			return ok, reason
		}
		return capability.RootExecutionAllowed()
	}
	if ok, reason := allowed(); !ok {
		return nil, fmt.Errorf("remote control is unavailable: %s", reason)
	}
	impl, err := newTerminalAs(username, shell, directory, rootAllowed)
	if err != nil {
		return nil, err
	}
	if cols > 0 && rows > 0 {
		if err := impl.term.Resize(cols, rows); err != nil {
			_ = impl.term.Close()
			return nil, err
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	session := &Session{term: impl.term, allowed: allowed, cancel: cancel}
	go func() {
		capability.CancelOnRevocation(ctx, cancel, allowed)
		if ctx.Err() != nil {
			session.Close()
		}
	}()
	return session, nil
}

func (s *Session) Allowed() (bool, string) { return s.allowed() }

func (s *Session) Read(buffer []byte) (int, error) { return s.term.Read(buffer) }
func (s *Session) Write(data []byte) (int, error) {
	if ok, reason := s.allowed(); !ok {
		return 0, fmt.Errorf("WebSSH revoked: %s", reason)
	}
	return s.term.Write(data)
}
func (s *Session) Resize(cols, rows int) error {
	if ok, reason := s.allowed(); !ok {
		return fmt.Errorf("WebSSH revoked: %s", reason)
	}
	return s.term.Resize(cols, rows)
}
func (s *Session) Wait() error { return s.term.Wait() }
func (s *Session) Close() error {
	var err error
	s.closeOnce.Do(func() {
		if s.cancel != nil {
			s.cancel()
		}
		err = s.term.Close()
	})
	return err
}
