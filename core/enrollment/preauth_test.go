package enrollment

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	enrollmentv1 "github.com/r11234567/komari-proto/gen/go/komari/enrollment/v1"
	"github.com/r11234567/komari-proto/gen/go/komari/enrollment/v1/enrollmentv1connect"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type stubEnrollmentService struct {
	enrollmentv1connect.UnimplementedEnrollmentServiceHandler
	gotPreauth string
	pollTimes  []time.Time
}

func (s *stubEnrollmentService) BeginEnrollment(_ context.Context, req *connect.Request[enrollmentv1.BeginEnrollmentRequest]) (*connect.Response[enrollmentv1.BeginEnrollmentResponse], error) {
	s.gotPreauth = req.Header().Get("X-Komari-Preauth-Token")
	return connect.NewResponse(&enrollmentv1.BeginEnrollmentResponse{
		DeviceCode:   "dev-1",
		UserCode:     "ABCD-1234",
		ExpiresAt:    timestamppb.New(time.Now().Add(time.Minute)),
		PollInterval: durationpb.New(5 * time.Second),
	}), nil
}

func (s *stubEnrollmentService) PollEnrollment(_ context.Context, _ *connect.Request[enrollmentv1.PollEnrollmentRequest]) (*connect.Response[enrollmentv1.PollEnrollmentResponse], error) {
	s.pollTimes = append(s.pollTimes, time.Now())
	return connect.NewResponse(&enrollmentv1.PollEnrollmentResponse{
		State: enrollmentv1.EnrollmentState_ENROLLMENT_STATE_APPROVED,
		Credentials: &enrollmentv1.AgentCredentials{
			AgentId:      "agent-preauth-1",
			AccessToken:  "acc",
			RefreshToken: "ref",
		},
	}), nil
}

func TestPreauthTokenHeaderAndFastFirstPoll(t *testing.T) {
	stub := &stubEnrollmentService{}
	_, handler := enrollmentv1connect.NewEnrollmentServiceHandler(stub)
	server := httptest.NewServer(handler)
	defer server.Close()

	client, err := New(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	client.SetPreauthToken("  preauth-secret-token  ")

	start := time.Now()
	id, err := client.Enroll(t.Context(), nil, nil)
	if err != nil {
		t.Fatalf("Enroll failed: %v", err)
	}
	if stub.gotPreauth != "preauth-secret-token" {
		t.Fatalf("got X-Komari-Preauth-Token=%q, want preauth-secret-token", stub.gotPreauth)
	}
	if id.AgentID != "agent-preauth-1" {
		t.Fatalf("AgentID=%q, want agent-preauth-1", id.AgentID)
	}
	if len(stub.pollTimes) != 1 || stub.pollTimes[0].Sub(start) >= 2*time.Second {
		t.Fatalf("expected fast first poll (<2s), got %d polls elapsed=%v", len(stub.pollTimes), stub.pollTimes[0].Sub(start))
	}
}
