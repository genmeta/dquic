#!/usr/bin/env python3
"""Read the firmware's USB console; some USB drivers reset the board on open."""
import sys
import serial

if len(sys.argv) != 2:
    raise SystemExit("usage: python tools/monitor.py PORT")
with serial.Serial(port=None, baudrate=115200, timeout=0.5) as monitor:
    monitor.dtr = False
    monitor.rts = False
    monitor.port = sys.argv[1]
    monitor.open()
    try:
        while True:
            chunk = monitor.read(monitor.in_waiting or 1)
            print(chunk.decode(errors="replace"), end="", flush=True)
    except KeyboardInterrupt:
        pass
