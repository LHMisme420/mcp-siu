import json, sys
from .engine import investigate
EXIT = {"CLEAN": 0, "SUSPECT": 10, "COMPROMISED": 20, "INDETERMINATE": 30}
if len(sys.argv) != 2:
    sys.exit("usage: python3 -m mcp_siu REPORT.json")
r = investigate(sys.argv[1])
print(json.dumps(r, indent=2, sort_keys=True))
sys.exit(EXIT[r["verdict"]])
