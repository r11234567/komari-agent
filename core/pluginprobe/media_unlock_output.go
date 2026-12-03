package pluginprobe

import (
	"bufio"
	"bytes"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
)

var mediaANSI = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
var mediaDivider = regexp.MustCompile(`^\[\s*([A-Za-z]+)(?:\s+\(IPv([46])\))?\s*\]\s*=*$`)
var mediaStatus = regexp.MustCompile(`^(.+?)\s+(YES|NO|Restricted|Banned|ERR|Failed|Unexpected)(?:\s+\(.*\))?$`)
var mediaCDN = regexp.MustCompile(`^(.+ CDN)\s+([A-Za-z0-9_-]{2,12})$`)
var mediaRegion = regexp.MustCompile(`\(Region: ([A-Za-z0-9_-]{1,12})\)$`)

func parseMediaUnlockOutput(data []byte, family uint32, groups []uint32) ([]*pluginjobv1.MediaUnlockServiceResult, error) {
	statuses := map[string]pluginjobv1.MediaUnlockStatus{
		"YES": pluginjobv1.MediaUnlockStatus_MEDIA_UNLOCK_STATUS_AVAILABLE, "NO": pluginjobv1.MediaUnlockStatus_MEDIA_UNLOCK_STATUS_UNAVAILABLE,
		"Restricted": pluginjobv1.MediaUnlockStatus_MEDIA_UNLOCK_STATUS_RESTRICTED, "Banned": pluginjobv1.MediaUnlockStatus_MEDIA_UNLOCK_STATUS_BANNED,
		"ERR": pluginjobv1.MediaUnlockStatus_MEDIA_UNLOCK_STATUS_ERROR, "Failed": pluginjobv1.MediaUnlockStatus_MEDIA_UNLOCK_STATUS_ERROR,
		"Unexpected": pluginjobv1.MediaUnlockStatus_MEDIA_UNLOCK_STATUS_ERROR,
	}
	var results []*pluginjobv1.MediaUnlockServiceResult
	var group uint32
	var subgroup string
	final := false
	inGroup := false
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(mediaANSI.ReplaceAllString(scanner.Text(), ""))
		if !final {
			final = strings.HasPrefix(line, "测试时间:")
			continue
		}
		if strings.HasPrefix(line, "检测完毕") {
			break
		}
		if divider := mediaDivider.FindStringSubmatch(line); divider != nil {
			if divider[2] != "" {
				inGroup = false
				subgroup = ""
				if divider[2] != strconv.FormatUint(uint64(family), 10) {
					continue
				}
				for _, candidate := range groups {
					if divider[1] == pluginjob.MediaUnlockGroupName(candidate) {
						group, inGroup = candidate, true
						break
					}
				}
			} else if inGroup && len(divider[1]) == 2 {
				subgroup = strings.ToUpper(divider[1])
			}
			continue
		}
		if !inGroup || !slices.Contains(groups, group) {
			continue
		}
		result := &pluginjobv1.MediaUnlockServiceResult{Group: group, IpFamily: family, Subgroup: subgroup}
		if match := mediaStatus.FindStringSubmatch(line); match != nil {
			result.Service = strings.TrimSpace(match[1])
			result.Status = statuses[match[2]]
			if region := mediaRegion.FindStringSubmatch(line); region != nil {
				result.Region = strings.ToUpper(region[1])
			}
		} else if match := mediaCDN.FindStringSubmatch(line); match != nil {
			result.Service = match[1]
			result.Status = pluginjobv1.MediaUnlockStatus_MEDIA_UNLOCK_STATUS_AVAILABLE
			result.Region = strings.ToUpper(match[2])
		} else {
			continue
		}
		results = append(results, result)
		if len(results) > 384 {
			return nil, errors.New("too many media unlock service results")
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return results, nil
}
