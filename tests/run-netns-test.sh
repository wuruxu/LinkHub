#!/bin/sh
set -eu
export NMCTL_PARENT_NETNS="$(readlink /proc/self/ns/net)"
export NMCTL_PARENT_MNTNS="$(readlink /proc/self/ns/mnt)"
export NMCTL_NETNS_TEST=1
unshare --mount --net --fork /usr/bin/python3 "$(dirname "$0")/test-shared-lan.py"
unshare --mount --net --fork /usr/bin/python3 "$(dirname "$0")/test-google-routing.py"
exec unshare --mount --net --fork /usr/bin/python3 "$(dirname "$0")/test-netns.py"
