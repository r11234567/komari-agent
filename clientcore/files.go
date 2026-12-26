package clientcore

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"connectrpc.com/connect"
	"github.com/komari-monitor/komari-agent/core/capability"
	"github.com/komari-monitor/komari-agent/files"
	filev1 "github.com/r11234567/komari-proto/gen/go/komari/file/v1"
	"google.golang.org/protobuf/proto"
)

const (
	fileOperationTimeout     = 5 * time.Minute
	fileStreamOperationLimit = 30 * time.Minute
	typedFilePayloadHeader   = "X-Komari-File-Payload"
	streamHeartbeatHeader    = "X-Komari-Stream-Heartbeat"
)

func (c *Client) runFileOperations(ctx context.Context) {
	executor := files.NewExecutor(ctx, files.ExecutorOptions{
		AuthorizeTransfer: c.authorize,
		WrapTransferClient: func(client *http.Client) *http.Client {
			if c.transferTransport != nil {
				client.Transport = c.transferTransport
			}
			return wrapWithDPoP(client, c)
		},
		RootAllowed: func() bool {
			ok, _ := capability.RootExecutionAllowed()
			return ok
		},
	})
	defer executor.Close()
	semaphore := make(chan struct{}, 4)
	pendingLimit := make(chan struct{}, 32)
	var retry retryPolicy
	for ctx.Err() == nil {
		if !waitForCapability(ctx, capability.WebSSHAllowed) {
			continue
		}
		streamCtx, touch, stopWatchdog := streamWatchdog(ctx, streamIdleTimeout)
		req := connect.NewRequest(&filev1.LeaseFileOperationsRequest{AgentId: c.agentIDValue()})
		c.authorize(req.Header())
		req.Header().Set("X-Komari-Workspace-Identity", "v1")
		req.Header().Set(typedFilePayloadHeader, "1")
		stream, err := c.files.LeaseFileOperations(streamCtx, req)
		if err != nil {
			timedOut := streamCtx.Err() != nil && ctx.Err() == nil
			stopWatchdog()
			if timedOut {
				err = errStreamIdleTimeout
			}
			if isUnsupported(err) || !retry.Wait(ctx, err) {
				return
			}
			continue
		}
		received := false
		for stream.Receive() {
			touch()
			received = true
			if stream.Msg().GetHeartbeat() {
				continue
			}
			assignment := stream.Msg().Assignment
			if assignment == nil {
				continue
			}
			if ok, _ := capability.WebSSHAllowed(); !ok {
				continue
			}
			select {
			case pendingLimit <- struct{}{}:
				go func(assignment *filev1.FileAssignment) {
					defer func() { <-pendingLimit }()
					select {
					case semaphore <- struct{}{}:
						defer func() { <-semaphore }()
					case <-ctx.Done():
						return
					}
					if err := c.attachFileOperation(ctx, assignment, executor); err != nil && ctx.Err() == nil {
						log.Printf("File operation failed: %v", err)
					}
				}(assignment)
			default:
				log.Printf("File operation queue full; dropping assignment %s without blocking stream", assignment.GetAssignmentId())
			}
		}
		streamErr := stream.Err()
		timedOut := streamCtx.Err() != nil && ctx.Err() == nil
		_ = stream.Close()
		stopWatchdog()
		if timedOut {
			streamErr = errStreamIdleTimeout
		}
		if received && !timedOut {
			retry.Reset()
		}
		if streamErr != nil && isUnsupported(streamErr) {
			return
		}
		if !retry.Wait(ctx, streamErr) {
			return
		}
	}
}

func (c *Client) attachFileOperation(parent context.Context, assignment *filev1.FileAssignment, executor *files.Executor) error {
	body := proto.CloneOf(assignment)
	body.Envelope = nil
	if err := c.verifyAgentControl(assignment.GetEnvelope(), body, "file:lease:"+body.GetAssignmentId(), nil); err != nil {
		return fmt.Errorf("verify file lease: %w", err)
	}
	timeout := fileOperationTimeout
	if assignment.GetTimeoutSeconds() > 0 {
		timeout = time.Duration(assignment.GetTimeoutSeconds()) * time.Second
	}
	if assignment.GetOperation() == filev1.FileOperation_FILE_OPERATION_DOWNLOAD_STREAM ||
		assignment.GetOperation() == filev1.FileOperation_FILE_OPERATION_UPLOAD_STREAM {
		timeout = fileStreamOperationLimit
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	accountAllowed := func() (bool, string) { return capability.WebSSHAccountAllowed(assignment.GetSystemUser()) }
	if ok, reason := accountAllowed(); !ok {
		return errors.New(reason)
	}
	go capability.CancelOnRevocation(ctx, cancel, accountAllowed)

	stream := c.fileAttachClient().AttachFileOperations(ctx)
	c.authorize(stream.RequestHeader())
	stream.RequestHeader().Set("X-Komari-Workspace-Identity", "v1")
	stream.RequestHeader().Set(typedFilePayloadHeader, "1")
	stream.RequestHeader().Set(streamHeartbeatHeader, "1")
	if err := stream.Send(&filev1.AttachFileOperationsRequest{
		Message: &filev1.AttachFileOperationsRequest_Attach{Attach: &filev1.AgentFileAttach{
			AgentId:      c.agentIDValue(),
			AssignmentId: assignment.GetAssignmentId(),
			RequestId:    assignment.GetRequestId(),
		}},
	}); err != nil {
		return err
	}
	response, err := stream.Receive()
	if err != nil {
		return err
	}
	command := response.GetAssignment()
	if command == nil {
		return errors.New("file assignment is missing from the attach response")
	}
	attached := proto.CloneOf(command)
	attached.Envelope = nil
	if !proto.Equal(attached, body) {
		return errors.New("file assignment parameters changed before attach")
	}
	if err := c.verifyAgentControl(command.GetEnvelope(), attached, "file:attach:"+body.GetAssignmentId(), c.replayGuard); err != nil {
		return fmt.Errorf("verify attached file operation: %w", err)
	}
	// Read the server side concurrently so grant expiry closes active workers,
	// including a long transfer, instead of waiting for the operation to finish.
	remoteClosed := make(chan struct{})
	go func() {
		defer close(remoteClosed)
		defer cancel()
		for {
			response, err := stream.Receive()
			if err != nil || response.GetCommand() != nil {
				return
			}
			// An empty response is a heartbeat after the assignment.
		}
	}()

	event := executor.ExecuteAssignment(ctx, command)
	event.RequestId = command.GetRequestId()
	if event.GetOperation() == filev1.FileOperation_FILE_OPERATION_UNSPECIFIED {
		event.Operation = command.GetOperation()
	}
	if err := stream.Send(&filev1.AttachFileOperationsRequest{
		Message: &filev1.AttachFileOperationsRequest_Event{Event: event},
	}); err != nil {
		return err
	}
	_ = stream.CloseRequest()
	<-remoteClosed
	return nil
}
