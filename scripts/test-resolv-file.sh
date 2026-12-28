#!/usr/bin/env bash
# Run from a Linux checkout with Go and Docker. Only the temporary test
# directory is shared read-only. All resolver files live in the container.
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT
if [[ -n ${DNSX_TEST_BINARY:-} ]]; then
    cp "$DNSX_TEST_BINARY" "$out/dnsx.test"
else
    CGO_ENABLED=0 GOMAXPROCS=4 timeout 420 go test -c -p 4 -o "$out/dnsx.test" .
fi
cp scripts/native-linux.sh "$out/"

# The mounted resolver file and the writable layer outlive a killed container.
cat >"$out/restart.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
testcmd=(/tests/dnsx.test -test.run '^TestNativeLinuxBackend$' -test.timeout=28s)
if [[ ! -f /tmp/original ]]; then
    upstream=$(ip -4 -o addr show lo | awk 'NR==1 {split($4,a,"/");print a[1]}')
    printf 'nameserver %s\noptions rotate ndots:1\n' "$upstream" >/tmp/original
    cat /tmp/original >/etc/resolv.conf
    export DNSX_CRASH_CHILD=1
    exec "${testcmd[@]}"
fi
cmp /tmp/installed /etc/resolv.conf
"${testcmd[@]}" -test.v
cmp /tmp/original /etc/resolv.conf
EOF

test_restart() (
    : >"$out/resolv.conf"
    id=$(timeout 30 docker create --network none -e GOMAXPROCS=4 -e DNSX_LINUX_BACKEND=file \
        -v "$out:/tests:ro" -v "$out/resolv.conf:/etc/resolv.conf" "$image" bash /tests/restart.sh)
    trap 'timeout 20 docker container rm --force "$id" >/dev/null' EXIT
    # waitForKill emits exactly five bytes once Install has succeeded.
    IFS= read -r -N 5 -t 30 ready < <(timeout 35 docker start --attach "$id")
    attached=$!
    [[ $ready == ready ]]
    timeout 10 docker exec "$id" cp /etc/resolv.conf /tmp/installed
    timeout 10 docker kill "$id"
    wait "$attached" || [[ $? == 137 ]]
    timeout -k 5 50 docker start --attach "$id"
    [[ $(docker inspect -f '{{.State.ExitCode}}' "$id") == 0 ]]
)

for base in debian:bookworm-slim alpine:3.22; do
    case "$base" in
        debian:*) install='apt-get update && apt-get install -y --no-install-recommends iproute2 util-linux mount python3' ;;
        alpine:*) install='apk add --no-cache bash iproute2 util-linux python3' ;;
    esac
    image=$(printf 'FROM %s\nRUN %s\n' "$base" "$install" | timeout 300 docker build -q -)
    for kind in file file-bind file-link; do
        printf 'Testing %s on %s\n' "$kind" "$base"
        timeout -k 5 50 docker run --rm --network none -e GOMAXPROCS=4 --cap-add NET_ADMIN --cap-add SYS_ADMIN \
            --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
            -v "$out:/tests:ro" -e DNSX_TEST_BINARY=/tests/dnsx.test \
            "$image" bash /tests/native-linux.sh "$kind" /tmp/work
    done
    printf 'Testing container restart on %s\n' "$base"
    test_restart
done
