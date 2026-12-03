import argparse, json, sys
from .engine import investigate
EXIT = {"CLEAN": 0, "SUSPECT": 10, "COMPROMISED": 20, "INDETERMINATE": 30}
ap = argparse.ArgumentParser(prog="mcp_siu")
ap.add_argument("report")
ap.add_argument("--keys", help="trust anchor passed to mcp_authscan.verify --keys")
a = ap.parse_args()
r = investigate(a.report, a.keys)
print(json.dumps(r, indent=2, sort_keys=True))
sys.exit(EXIT[r["verdict"]])
