import json, sys
from .engine import investigate
EXIT = {"CLEAN": 0, "SUSPECT": 10, "COMPROMISED": 20, "INDETERMINATE": 30}
r = investigate(open(sys.argv[1], "rb").read() if len(sys.argv) > 1 else sys.stdin.buffer.read())
print(json.dumps(r, indent=2, sort_keys=True)); sys.exit(EXIT[r["verdict"]])
