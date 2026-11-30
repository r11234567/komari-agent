package trafficwatch

import (
	"encoding/json"
	"github.com/google/uuid"
	"os"
	"strings"
	"testing"
	"time"
)

func TestManagedDetailsSurviveHourHandoff(t *testing.T) {
	at := time.Now().UTC().Truncate(time.Hour)
	h := hourSummary{Hour: at, StartedAt: at, Through: at.Add(captureSlice), Segment: uuid.NewString(), Workloads: map[string]Traffic{"session-1.scope": {RX: 12}}, Observed: Traffic{RX: 99}}
	h.Programs.merge(programSummary{State: "healthy", Rows: []programRow{{"session-1.scope", "curl", Traffic{RX: 12}}}})
	h.Exchanges.merge(exchangeSummary{TCP: "healthy", Unix: "unavailable", Rows: []exchangeRow{{exchangeKey{"entry.service", "site.service", "tcp"}, 21}}})
	h.Containers.merge(containerSummary{State: "partial", Rows: []containerRow{{containerKey{strings.Repeat("a", 64), "uplink", ""}, "site", Traffic{TX: 9}}}})
	body, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	name := "segment-" + at.Format("20060102T15") + "-" + h.Segment + ".json"
	if err := root.WriteFile(name, body, 0600); err != nil {
		t.Fatal(err)
	}
	req, err := ReadUpload(root, name, at.Add(-time.Hour), at.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	out := req.GetSegment()
	if len(out.GetSocketPrograms()) != 1 || len(out.GetLocalExchanges()) != 1 || len(out.GetContainerPaths()) != 1 {
		t.Fatal(out)
	}
	if out.SocketPrograms[0].Bytes.GetRxBytes() != 12 || out.LocalExchanges[0].SourceWorkload != "entry.service" || out.LocalExchanges[0].Bytes != 21 || out.ContainerPaths[0].DisplayName != "site" || out.ContainerPaths[0].Bytes.GetTxBytes() != 9 || out.Observed.GetRxBytes() != 99 {
		t.Fatal(out)
	}
}
