"""Generate a synthetic Linux auth.log with a small embedded incident.

Phase 5: the generator itself now lives in backend/app/synthetic/auth_log.py (so the
evaluation harness and the Docker demo can use it). This script is a thin wrapper.

Usage:  python samples/generate_auth_log.py --out samples/auth_synthetic.log --seed 7
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app.synthetic.auth_log import generate  # noqa: E402

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="samples/auth_synthetic.log")
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    data = generate(args.seed)
    with open(args.out, "w") as f:
        f.write("\n".join(data) + "\n")
    print(f"Wrote {len(data)} lines to {args.out}")
