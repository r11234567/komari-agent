package clientcore

import (
	"bufio"
	"connectrpc.com/connect"
	"context"
	"encoding/json"
	"errors"
	"github.com/google/uuid"
	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/komari-monitor/komari-agent/internal/qgaaudit"
	v1 "github.com/r11234567/komari-proto/gen/go/komari/agent/v1"
	report "github.com/r11234567/komari-proto/gen/go/komari/report/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
	"io"
	"log"
	"net"
	"os"
	"time"
)

var errQGAPanel = errors.New("QGA panel submission failed")

func (c *Client) qgaConsented() bool {
	return c.hostManifest != nil && c.hostTrust != nil && qgaaudit.Consented(c.hostManifest.ServiceName, c.hostTrust.AgentID)
}
func (c *Client) qgaAllowed() bool {
	if os.Geteuid() != 0 || c.privilegedStore == nil || c.hostManifest == nil || c.hostTrust == nil {
		return false
	}
	s := c.privilegedStore.Effective()
	if !s.QgaAuditEnabled || s.RequiredPrivilegeMode != report.PrivilegeMode_PRIVILEGE_MODE_LINUX_ROOT {
		return false
	}
	if !c.qgaConsented() {
		return false
	}
	p, e := hostops.ReadPolicy(c.hostManifest)
	return e == nil && p.PrivilegeMode == int32(s.RequiredPrivilegeMode) && (p.HostSettings == nil || c.privilegedStore.State().AppliedRevision > p.HostRevision || p.HostSettings.QgaAuditEnabled)
}
func (c *Client) runQGAAudit(ctx context.Context) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	var cancel context.CancelFunc
	var done chan error
	var next, enabledSince, lastHealth time.Time
	defer func() {
		if cancel != nil {
			cancel()
			<-done
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case err := <-done:
			cancel()
			cancel = nil
			done = nil
			next = time.Now().Add(30 * time.Second)
			if err != nil && ctx.Err() == nil {
				log.Printf("QGA audit stream interrupted: %v", err)
				if !errors.Is(err, errQGAPanel) && c.qgaAllowed() && time.Since(lastHealth) >= 15*time.Minute {
					if e := c.publishQGA(ctx, qgaaudit.Event{ID: uuid.NewString(), Operation: "helper_unavailable", At: time.Now().UTC()}); e == nil {
						lastHealth = time.Now()
					}
				}
			}
		case <-tick.C:
			if !c.qgaAllowed() {
				enabledSince = time.Time{}
				if cancel != nil {
					cancel()
					<-done
					cancel = nil
					done = nil
				}
				continue
			}
			if enabledSince.IsZero() {
				enabledSince = time.Now()
			}
			if cancel == nil && time.Now().After(next) {
				var child context.Context
				child, cancel = context.WithCancel(ctx)
				done = make(chan error, 1)
				go func(result chan<- error, since time.Time) { result <- c.readQGAEvents(child, since) }(done, enabledSince)
			}
		}
	}
}
func (c *Client) readQGAEvents(ctx context.Context, since time.Time) error {
	var dial net.Dialer
	conn, e := dial.DialContext(ctx, "unix", "/run/komari-system-helper.sock")
	if e != nil {
		return e
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	s := bufio.NewScanner(conn)
	s.Buffer(make([]byte, 512), 1024)
	for s.Scan() {
		var v qgaaudit.Event
		if !c.qgaAllowed() {
			return nil
		}
		if json.Unmarshal(s.Bytes(), &v) != nil {
			return errors.New("invalid QGA helper event")
		}
		if v.At.Before(since) {
			continue
		}
		err := c.publishQGA(ctx, v)
		if v.Operation == "exec_status_requested" && connect.CodeOf(err) == connect.CodeFailedPrecondition {
			// Older panels do not accept this optional observation.
			continue
		}
		if err != nil {
			return errors.Join(errQGAPanel, err)
		}
	}
	if err := s.Err(); err != nil {
		return err
	}
	return io.EOF
}

func (c *Client) publishQGA(ctx context.Context, v qgaaudit.Event) error {
	req := connect.NewRequest(&v1.PublishEventRequest{Event: &v1.AgentEvent{AgentId: c.agentIDValue(), EventId: v.ID, OccurredAt: timestamppb.New(v.At), Type: v1.AgentEventType_AGENT_EVENT_TYPE_QGA_OPERATION, Message: v.Operation}})
	c.authorize(req.Header())
	send, end := context.WithTimeout(ctx, requestDeadline)
	_, err := c.events.PublishEvent(send, req)
	end()
	return err
}
