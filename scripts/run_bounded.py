#!/usr/bin/env python3
"""Run a command with a whole-process-group wall-clock limit."""
import os,signal,subprocess,sys,time
limit=int(sys.argv[1]); command=sys.argv[2:]
p=subprocess.Popen(command,start_new_session=True)
try: raise SystemExit(p.wait(timeout=limit))
except subprocess.TimeoutExpired:
 print(f'Whole-command limit {limit}s reached',file=sys.stderr)
 os.killpg(p.pid,signal.SIGTERM)
 try:p.wait(timeout=10)
 except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait()
 raise SystemExit(124)
