//go:build !linux

package clientcore

import "context"

func (*Client) qgaConsented() bool          { return false }
func (*Client) runQGAAudit(context.Context) {}
