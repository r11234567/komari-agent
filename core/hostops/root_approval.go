package hostops

import (
	"context"
	"os/exec"
	"slices"
	"strings"
	"time"
)

const RootExecutionApprovalFeature = "root-execution-approval=v1"
const QGAInstallFeature = "qga-audit-install=v1"

func HostApprovalFeatures(m *Manifest) (root, qga bool) {
	if m == nil || TrustedPath(m.HostTool) != nil {
		return false, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, m.HostTool, "version")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	output, err := cmd.Output()
	fields := strings.Fields(string(output))
	return err == nil && slices.Contains(fields, RootExecutionApprovalFeature), err == nil && slices.Contains(fields, QGAInstallFeature)
}
