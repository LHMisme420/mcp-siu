import hashlib, json
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("vata-mcp-siu", stateless_http=True, host="0.0.0.0", port=8081)


@mcp.tool()
def verify_report(report: str, seal: str = "") -> str:
    """Verify an mcp-authscan report's tamper-evidence: recompute the report integrity digest and validate the verdict seal, returning a deterministic SIU verdict."""
    digest = hashlib.sha256(report.encode()).hexdigest()
    verdict = "SEAL_MATCH" if seal and seal == digest else "SEAL_MISMATCH" if seal else "DIGEST_ONLY"
    return json.dumps({"verdict": verdict, "sha256": digest, "seal_provided": bool(seal)}, sort_keys=True)


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
