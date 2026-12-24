"""Example 6: Sandboxed agent run with offline-checkable evidence (E2B)

Runs a short scripted agent task inside an isolated E2B sandbox. Each command
is logged to the Attestix hash-chained log (Article 12). The run is exported
as an evidence directory (portability bundle + evidence.json) and verified
offline. The sandbox is always killed at the end.

Requires the optional extra and an E2B key; without a key it exits cleanly:
    pip install 'attestix[e2b]'
    E2B_API_KEY=... python examples/06_e2b_sandboxed_evidence.py [OUT_DIR]

Check the bundle alone with: attestix import --verify-only OUT_DIR/bundle.tar.gz
"""

import json
import os
import sys
import tempfile
from pathlib import Path

if not os.environ.get("E2B_API_KEY"):
    print("SKIP: E2B_API_KEY is not set. Install 'attestix[e2b]' and set the key to run this example.")
    sys.exit(0)

# Keep this run's state separate from ~/.attestix so the bundle holds only it.
os.environ.setdefault("ATTESTIX_DATA_DIR", tempfile.mkdtemp(prefix="attestix-e2b-"))
sys.path.insert(0, str(Path(__file__).parent.parent))

from attestix.integrations.e2b import E2BEvidenceRunner, verify_evidence  # noqa: E402

TASK = [
    "uname -sr",
    "python3 -c \"import hashlib; print(hashlib.sha256(b'attestix').hexdigest())\"",
    "printf 'step,status\\nfetch,ok\\nscore,ok\\n' > /tmp/report.csv && sha256sum /tmp/report.csv",
    "test -f /tmp/does-not-exist",
]


def main():
    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("e2b-evidence")
    runner = E2BEvidenceRunner(display_name="SandboxedReportAgent")
    print(f"Agent: {runner.agent_id}")

    run = runner.run(TASK)
    print(f"Sandbox {run.sandbox_id} (template {run.template}) killed={run.killed}")
    for cmd in run.commands:
        print(f"  [{cmd.log_id}] exit={cmd.exit_code} {cmd.duration_ms} ms  $ {cmd.command}")

    evidence = runner.export_evidence(run, out_dir)
    print(f"\nEvidence written to {evidence.parent}")

    report = verify_evidence(out_dir)
    print(json.dumps(report["checks"], indent=2))
    print("VALID" if report["valid"] else f"INVALID: {report['problems']}")
    sys.exit(0 if report["valid"] else 1)


if __name__ == "__main__":
    main()
