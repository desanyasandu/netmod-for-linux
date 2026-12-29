#!/bin/sh
export PYTHONPATH=/usr/lib/netmod${PYTHONPATH:+:$PYTHONPATH}
export PYTHONDONTWRITEBYTECODE=1
exec python3 -m netmod_gui "$@"
