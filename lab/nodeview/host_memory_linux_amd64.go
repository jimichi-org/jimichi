//go:build linux && amd64

package nodeview

import (
	"errors"
	"io"
	"io/fs"
	"os"
)

func availableHostMemory() (uint64, error) {
	meminfo, err := readHostMemoryFile("/proc/meminfo")
	if err != nil {
		return hostProbeFailed("meminfo", err)
	}
	cgroups, groupsErr := readHostMemoryFile("/proc/cgroups")
	membership, membershipErr := readHostMemoryFile("/proc/self/cgroup")
	if errors.Is(groupsErr, fs.ErrNotExist) && errors.Is(membershipErr, fs.ErrNotExist) {
		filesystems, err := readHostMemoryFile("/proc/filesystems")
		if err != nil {
			return hostProbeFailed("filesystems", err)
		}
		if !memoryCgroupsAbsent(filesystems) {
			return hostProbeFailed("filesystems", nil)
		}
		available, err := hostMemAvailable(meminfo)
		if err != nil {
			return hostProbeFailed("meminfo", err)
		}
		return available, nil
	}
	if groupsErr != nil {
		return hostProbeFailed("cgroups", groupsErr)
	}
	if membershipErr != nil {
		return hostProbeFailed("membership", membershipErr)
	}
	mounts, err := readHostMemoryFile("/proc/self/mountinfo")
	if err != nil {
		return hostProbeFailed("mountinfo", err)
	}
	available, err := availableCgroupMemory(meminfo, cgroups, membership, mounts, readHostMemoryFile)
	if err != nil {
		return hostProbeFailed("cgroup", err)
	}
	finalMembership, err := readHostMemoryFile("/proc/self/cgroup")
	if err != nil {
		return hostProbeFailed("membership", err)
	}
	finalMounts, err := readHostMemoryFile("/proc/self/mountinfo")
	if err != nil {
		return hostProbeFailed("mountinfo", err)
	}
	if !memoryTopologyStable(cgroups, membership, mounts, finalMembership, finalMounts) {
		return hostProbeFailed("topology_changed", nil)
	}
	return available, nil
}

func readHostMemoryFile(name string) ([]byte, error) {
	file, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	const maximum = 1 << 20
	data, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || len(data) > maximum {
		return nil, ErrUnsupported
	}
	return data, nil
}
