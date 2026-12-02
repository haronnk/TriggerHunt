"""Upload a run's evidence package to the S3 Object Lock evidence bucket (CFIR Unit III).

    uv run python -m recorder.upload runs/<run-id> --bucket <evidence bucket> [--profile triggerhunt]

Each file goes to s3://<bucket>/runs/<run-id>/<file> with:
  * SSE-KMS (the bucket policy rejects anything else)
  * x-amz-checksum-sha256, so S3 verifies the bytes it stored match what we hashed
  * the bucket's default Object Lock retention (write-once until it expires)
The local evidence manifest is uploaded last, so its presence marks a complete upload.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
from pathlib import Path


def _b64_sha256(path: Path) -> str:
    return base64.b64encode(hashlib.sha256(path.read_bytes()).digest()).decode()


def upload(run_dir: Path, bucket: str, s3, prefix: str = "runs") -> list[dict]:
    files = sorted(p for p in run_dir.rglob("*") if p.is_file())
    files.sort(key=lambda p: p.name == "evidence-manifest.json")  # manifest last
    out = []
    for p in files:
        key = f"{prefix}/{run_dir.name}/{p.relative_to(run_dir).as_posix()}"
        resp = s3.put_object(
            Bucket=bucket,
            Key=key,
            Body=p.read_bytes(),
            ServerSideEncryption="aws:kms",
            ChecksumAlgorithm="SHA256",
            ChecksumSHA256=_b64_sha256(p),
        )
        out.append(
            {
                "key": key,
                "version_id": resp.get("VersionId"),
                "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
            }
        )
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("run_dir", type=Path)
    ap.add_argument("--bucket", required=True)
    ap.add_argument("--profile")
    a = ap.parse_args()
    import boto3

    s3 = boto3.Session(profile_name=a.profile).client("s3")
    for item in upload(a.run_dir, a.bucket, s3):
        print(f"{item['key']}  version={item['version_id']}  sha256={item['sha256'][:16]}…")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
