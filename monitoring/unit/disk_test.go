package monitoring

import (
	"testing"
	"time"

	"github.com/shirou/gopsutil/v4/disk"
)

func TestCachedDiskPartitionsTTL(t *testing.T) {
	origParts := diskPartitionsFunc
	origNow := diskCacheNow
	t.Cleanup(func() {
		diskPartitionsFunc = origParts
		diskCacheNow = origNow
		resetDiskPartitionsCache()
	})
	resetDiskPartitionsCache()

	now := time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)
	diskCacheNow = func() time.Time { return now }

	calls := 0
	diskPartitionsFunc = func(bool) ([]disk.PartitionStat, error) {
		calls++
		return []disk.PartitionStat{{Device: "/dev/sda1", Mountpoint: "/", Fstype: "ext4"}}, nil
	}

	if parts, err := cachedDiskPartitions(); err != nil || len(parts) != 1 || calls != 1 {
		t.Fatalf("first call: parts=%v err=%v calls=%d", parts, err, calls)
	}
	now = now.Add(29 * time.Second)
	if _, err := cachedDiskPartitions(); err != nil || calls != 1 {
		t.Fatalf("cached call: err=%v calls=%d, want 1", err, calls)
	}
	now = now.Add(2 * time.Second)
	if _, err := cachedDiskPartitions(); err != nil || calls != 2 {
		t.Fatalf("expired call: err=%v calls=%d, want 2", err, calls)
	}
}

func TestIsPhysicalDiskMountpointBoundary(t *testing.T) {
	kept := []string{
		"/",
		"/development",
		"/devops",
		"/runtime",
		"/system",
		"/tmpdata",
		"/var/lib/docker-data",
	}
	for _, mp := range kept {
		if !isPhysicalDisk(disk.PartitionStat{Device: "/dev/sda1", Mountpoint: mp, Fstype: "ext4"}) {
			t.Errorf("expected mountpoint %q to be kept as physical disk", mp)
		}
	}

	excluded := []string{
		"/dev",
		"/dev/shm",
		"/proc",
		"/proc/sys",
		"/sys/fs/cgroup",
		"/var/lib/docker/overlay2",
		"/etc/hosts",
		"/etc/hostname",
		"/run",
		"/run/lock",
		"/tmp",
		"/tmp/work",
	}
	for _, mp := range excluded {
		if isPhysicalDisk(disk.PartitionStat{Device: "/dev/sda1", Mountpoint: mp, Fstype: "ext4"}) {
			t.Errorf("expected mountpoint %q to be excluded", mp)
		}
	}
}
