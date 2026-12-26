#!/bin/sh
# Administrative CA host only. Set these constants in a private copy.
set -eu
cd "$HOME/williamtells-bb"
exec docker run --rm -i --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --entrypoint python \
    -v "$PWD/node-ca:/authority" -v "$PWD/node-pki:/ingress" \
    -v "$PWD/recovery/managed_enrollment.py:/enroll.py:ro" \
    williamtells-host:pull-0158 -B /enroll.py mac-wt1
