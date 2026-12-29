#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../internal/trafficwatch/ebpf"
clang=${CLANG:-clang-18}
includes="/usr/include/$(gcc -dumpmachine)"
for target in bpfel bpfeb; do
    for source in capture workloads programs drops exchanges containers cgroup_mkdir; do
        "$clang" -target "$target" -g -O2 -Wall -Werror -I "$includes" \
            -fdebug-compilation-dir=. -c "$source.c" -o "${source}_$target.o"
    done
done
