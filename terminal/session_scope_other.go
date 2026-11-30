//go:build !linux && !windows

package terminal

import "os/exec"

type sessionScope struct{}

func prepareSessionScope(*exec.Cmd) *sessionScope { return nil }
func unsupportedSessionScope(error) bool          { return false }
func (*sessionScope) close()                      {}
