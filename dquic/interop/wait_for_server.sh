#!/bin/sh
set -eu

log=$1
shift

# The Runner checks unknown cases with only a client container. Preserve the
# peer's own exit-127 guard without waiting for a server in that check.
case "${TESTCASE:-}" in
    handshake|transfer|multiconnect|keyupdate|http3)
        attempts=0
        until grep -q '^Serving HTTP/' "$log" 2>/dev/null; do
            attempts=$((attempts + 1))
            if [ "$attempts" -ge 300 ]; then
                echo "dquic server did not become ready" >&2
                exit 1
            fi
            sleep 0.1
        done
        ;;
esac

exec "$@"
