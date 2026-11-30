package trafficwatch

import (
	"encoding/json"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"regexp"
	"strings"
)

var containerScope = regexp.MustCompile(`^(docker|cri-containerd|libpod)-([a-f0-9]{64})\.scope$`)
var containerID = regexp.MustCompile(`^[a-f0-9]{64}$`)
var containerName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)

// Never contact a privileged Docker socket. Open beneath the canonical root,
// reject symlinks, named pipes, oversized and non-root-owned metadata.
func dockerName(root, id string) string {
	if !containerID.MatchString(id) {
		return ""
	}
	dir, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return ""
	}
	defer unix.Close(dir)
	var st unix.Stat_t
	if unix.Fstat(dir, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 {
		return ""
	}
	fd, err := unix.Openat2(dir, id+"/config.v2.json", &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return ""
	}
	f := os.NewFile(uintptr(fd), "container metadata")
	defer f.Close()
	const max = 256 << 10
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Mode&0022 != 0 || st.Size < 2 || st.Size > max {
		return ""
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || len(b) > max {
		return ""
	}
	var metadata struct {
		Name string
		ID   string
	}
	if json.Unmarshal(b, &metadata) != nil || metadata.ID != id {
		return ""
	}
	name := strings.TrimPrefix(metadata.Name, "/")
	if !containerName.MatchString(name) {
		return ""
	}
	return name
}
