#!/bin/bash
set -euo pipefail

kind=$1
work=$2
if [ "${DNSX_PRIVATE_NETNS:-}" != 1 ]; then
    exec unshare --net --mount --propagation private env DNSX_PRIVATE_NETNS=1 bash "$0" "$@"
fi
mkdir -p "$work"
mount -t tmpfs -o mode=755 tmpfs /run
mkdir -p /run/dbus /run/systemd/resolve
if [[ "$kind" != file* ]]; then mount -t sysfs sysfs /sys; fi
ip link set lo up
if [ "$kind" != nm ]; then
    if [[ "$kind" != file* ]]; then
        ip link add smoke-dummy type dummy
        ip addr add 192.0.2.253/32 dev smoke-dummy
        ip link set smoke-dummy up
    fi
    upstream=$(ip -4 -o addr show lo | awk 'NR==1 {split($4,a,"/");print a[1]}')
fi
dbus_pid=''
daemon_pid=''
cleanup() {
    if [ -n "$daemon_pid" ]; then kill "$daemon_pid" 2>/dev/null || true; wait "$daemon_pid" 2>/dev/null || true; fi
    if [ -n "$dbus_pid" ]; then kill "$dbus_pid" 2>/dev/null || true; wait "$dbus_pid" 2>/dev/null || true; fi
}
trap cleanup EXIT
case "$kind" in
    file|file-bind|file-link)
        mount -t tmpfs -o mode=755 tmpfs /etc
        printf 'hosts: dns\n' >/etc/nsswitch.conf
        printf 'nameserver %s\noptions rotate ndots:1\n' "$upstream" >"$work/original"
        case "$kind" in
            file-bind)
                cp "$work/original" "$work/servers"
                touch /etc/resolv.conf
                mount --bind "$work/servers" /etc/resolv.conf
                ;;
            file-link)
                cp "$work/original" /run/systemd/resolve/resolv.conf
                ln -s /run/systemd/resolve/resolv.conf /etc/resolv.conf
                ;;
            file) cp "$work/original" /etc/resolv.conf ;;
        esac
        GODEBUG=netdns=cgo DNSX_LINUX_BACKEND=file "${DNSX_TEST_BINARY:?test binary required}" -test.v -test.run '^Test(NativeLinuxBackend|ResolverFile.*)$' -test.timeout=28s
        cmp "$work/original" /etc/resolv.conf
        if [ "$kind" = file-link ]; then test -L /etc/resolv.conf; fi
        exit 0
        ;;
    resolved)
        mkdir -p /run/systemd/resolved.conf.d
        printf '[Resolve]\nDNS=%s\nFallbackDNS=\n' "$upstream" >/run/systemd/resolved.conf.d/dnsx.conf
        if [ ! -L /etc/resolv.conf ]; then
            touch "$work/resolv.conf"
            mount --bind "$work/resolv.conf" /etc/resolv.conf
        fi
        chown systemd-resolve:systemd-resolve /run/systemd/resolve
        dbus-daemon --system --nofork --nopidfile >"$work/dbus.log" 2>&1 & dbus_pid=$!
        while [ ! -S /run/dbus/system_bus_socket ]; do kill -0 "$dbus_pid"; done
        /usr/lib/systemd/systemd-resolved >"$work/resolved.log" 2>&1 & daemon_pid=$!
        while ! resolvectl status >/dev/null 2>&1; do kill -0 "$daemon_pid"; done
        if [ ! /etc/resolv.conf -ef /run/systemd/resolve/stub-resolv.conf ]; then
            mount --bind /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
        fi
        ;;
    nm)
        root=${DNSX_NM_ROOT:?NetworkManager package root required}
        export PATH="$root/usr/bin:$root/usr/sbin:$PATH"
        export LD_LIBRARY_PATH="$root/usr/lib/x86_64-linux-gnu"
        mkdir -p "$work/system.d" /run/NetworkManager
        cp /usr/share/dbus-1/system.d/*.conf "$work/system.d/"
        cp "$root"/usr/share/dbus-1/system.d/*.conf "$work/system.d/"
        mount --bind "$work/system.d" /usr/share/dbus-1/system.d
        touch /run/systemd/resolve/stub-resolv.conf
        cat >"$work/nm.conf" <<'CONF'
[main]
dns=dnsmasq
rc-manager=file
no-auto-default=*
[logging]
level=INFO
CONF
        dbus-daemon --system --nofork --nopidfile >"$work/dbus.log" 2>&1 & dbus_pid=$!
        while [ ! -S /run/dbus/system_bus_socket ]; do kill -0 "$dbus_pid"; done
        NetworkManager --no-daemon --config "$work/nm.conf" --state-file /run/NetworkManager/nm-state >"$work/nm.log" 2>&1 & daemon_pid=$!
        while ! nmcli general status >/dev/null 2>&1; do kill -0 "$daemon_pid"; done
        rm /run/systemd/resolve/stub-resolv.conf
        touch /run/NetworkManager/resolv.conf
        ln -s /run/NetworkManager/resolv.conf /run/systemd/resolve/stub-resolv.conf
        ;;
    resolvconf)
        root=${DNSX_RESOLVCONF_ROOT:?resolvconf package root required}
        export PATH="$root/sbin:$PATH"
        mount --bind "$root/etc/resolvconf" /etc/resolvconf
        mkdir -p "$work/lib-up" "$work/lib-work"
        mount -t overlay overlay -o "lowerdir=/usr/lib,upperdir=$work/lib-up,workdir=$work/lib-work" /usr/lib
        cp -r "$root/lib/resolvconf" /lib/
        mkdir -p /run/resolvconf
        touch /run/resolvconf/enable-updates
        ln -s /run/resolvconf/resolv.conf /run/systemd/resolve/stub-resolv.conf
        printf 'nameserver %s\n' "$upstream" | resolvconf -a lo.baseline
        ;;
    *) printf "unknown backend %s\n" "$kind" >&2; exit 2 ;;
esac
cat /etc/resolv.conf
GODEBUG=netdns=cgo DNSX_LINUX_BACKEND=$kind "${DNSX_TEST_BINARY:?test binary required}" -test.v -test.run '^TestNativeLinuxBackend$' -test.timeout=28s
