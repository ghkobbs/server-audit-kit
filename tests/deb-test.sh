#!/bin/bash
# Build the .deb and install, run, upgrade and purge it inside a throwaway container:
#   docker run --rm -v "$PWD:/src:ro" debian:12 bash /src/tests/deb-test.sh
set -u
[ -f /.dockerenv ] || { echo "refusing to run outside a container" >&2; exit 2; }
fail=0
check() { local d=$1; shift; if "$@" >/dev/null 2>&1; then echo "  ok    $d"; else echo "  FAIL  $d"; fail=1; return 1; fi; }
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null 2>&1
apt-get install -y -qq --no-install-recommends git ca-certificates >/dev/null 2>&1
rm -rf /work && cp -R /src /work && cd /work || exit 2
deb=$(packaging/build-deb.sh | cut -d' ' -f1)
check "package builds" test -s "$deb"
check "control is valid" dpkg-deb --info "$deb"
apt-get install -y -qq "./$deb" >/tmp/apt.out 2>&1
check "package installs with its dependencies" dpkg -s server-audit-kit || tail -n 20 /tmp/apt.out
check "audit.conf is a conffile" grep -q /etc/security-audit/audit.conf /var/lib/dpkg/info/server-audit-kit.conffiles
check "units point at /usr/sbin" grep -q "ExecStart=/usr/sbin/security-audit" /lib/systemd/system/security-audit.service
mkdir -p /run/sshd
NO_SEND=1 security-audit >/tmp/run.out 2>&1
check "audit runs from the package" grep -q "baseline recorded" /var/lib/security-audit/status
check "self-check passes on a clean install" bash -c '! grep -q "own files were changed" /var/log/security-audit/latest.txt'
check "install.sh refuses to run over the package" bash -c '! ./install.sh --dry-run </dev/null'
apt-get install -y -qq --reinstall "./$deb" >/dev/null 2>&1
check "upgrade/reinstall flags new sections" test -e /var/lib/security-audit/ack-new-sections
dpkg --purge server-audit-kit >/dev/null 2>&1
check "purge removes everything" test ! -e /usr/sbin/security-audit -a ! -e /var/lib/security-audit -a ! -e /etc/security-audit
[ $fail = 0 ] && echo "deb test passed" || echo "deb test FAILED"
exit $fail
