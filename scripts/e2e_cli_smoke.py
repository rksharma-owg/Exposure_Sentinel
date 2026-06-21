#!/usr/bin/env python
"""End-to-end smoke test: setup → add domain → verify → scan → export.

Mocks the DeHashed API via respx. Verifies the full CLI workflow produces
exported reports in all formats.
"""
import asyncio
import json
import os
import shutil
import sys
from pathlib import Path

# Force clean state
HOME = "/tmp/es-e2e"
shutil.rmtree(HOME, ignore_errors=True)
os.environ["EXPOSURE_SENTINEL_HOME"] = HOME
os.environ["EXPOSURE_SENTINEL_ENVIRONMENT"] = "development"
os.environ["EXPOSURE_SENTINEL_SECRETS_BACKEND"] = "local_encrypted"
os.environ["EXPOSURE_SENTINEL_MASTER_KEK"] = ""

# Ensure backend on path
sys.path.insert(0, "/home/z/my-project/exposure-sentinel/backend")

import respx
from httpx import Response

from app.cli import app
from typer.testing import CliRunner

runner = CliRunner()


def main():
    # Mock DeHashed: validation succeeds, then search returns 1 record
    with respx.mock(base_url="https://api.dehashed.com") as r:
        r.get("/search").mock(
            return_value=Response(200, json={
                "entries": [
                    {
                        "id": 1,
                        "email": "alice@example.com",
                        "username": "alice",
                        "password": "supersecret123",  # redacted
                        "hashed_password": "$2b$12$abcdefghijklmnopqrstuv",
                        "database_name": "AcmeBreach2023",
                    }
                ],
                "balance": 95,
                "took": 142,
            })
        )

        # 1. Bootstrap (status command bootstraps the SQLite DB)
        print("=== Step 1: Bootstrap ===")
        r1 = runner.invoke(app, ["status"], catch_exceptions=False)
        print(r1.output)
        assert r1.exit_code == 0

        # 2. Setup the API key (via direct service call since getpass is tricky in test)
        print("\n=== Step 2: Setup API key (direct) ===")
        async def _setup():
            from app.standalone import ensure_bootstrap, standalone_session
            from app.services.api_keys import ApiKeyService
            from app.standalone import make_principal
            await ensure_bootstrap()
            async with standalone_session() as session:
                svc = ApiKeyService(session)
                ok, masked, err = await svc.save_key(
                    org_id="default", principal=make_principal(),
                    key="dh_test_key_1234567890_abcdef",
                )
                await session.commit()
                return ok, masked, err
        ok, masked, err = asyncio.run(_setup())
        assert ok, f"setup failed: {err}"
        print(f"  Key saved: {masked}")

        # 3. Verify status
        print("\n=== Step 3: Status ===")
        r3 = runner.invoke(app, ["status"], catch_exceptions=False)
        assert "yes" in r3.output  # API key configured
        print(r3.output)

        # 4. Add a domain (skip DNS verification — directly mark as verified)
        print("\n=== Step 4: Add & verify domain ===")
        async def _add_domain():
            from app.standalone import standalone_session
            from app.models.domain import VerifiedDomain, DomainStatus
            from datetime import datetime, timezone
            async with standalone_session() as session:
                row = VerifiedDomain(
                    org_id="default",
                    domain="example.com",
                    status=DomainStatus.VERIFIED,
                    added_by_user_id="cli-admin",
                    verified_at=datetime.now(timezone.utc),
                )
                session.add(row)
                await session.commit()
                return row.id
        domain_id = asyncio.run(_add_domain())
        print(f"  Domain example.com added (id={domain_id})")

        # 5. Run a scan
        print("\n=== Step 5: Run scan ===")
        r5 = runner.invoke(app, ["scan", "--reason", "E2E smoke test TICKET-1"], catch_exceptions=False)
        print(r5.output)
        assert r5.exit_code == 0

        # 6. Get scan ID from history
        print("\n=== Step 6: History ===")
        r6 = runner.invoke(app, ["history"], catch_exceptions=False)
        print(r6.output)
        # Extract scan id
        import re
        m = re.search(r"([a-f0-9]{8})", r6.output)
        assert m, "No scan ID found"
        scan_id_prefix = m.group(1)

        # Get full scan ID
        async def _get_scan_id():
            from app.standalone import standalone_session
            from app.models.scan import Scan
            from sqlalchemy import select
            async with standalone_session() as session:
                rows = (await session.scalars(
                    select(Scan).where(Scan.org_id == "default").order_by(Scan.started_at.desc())
                )).all()
                return rows[0].id if rows else None
        scan_id = asyncio.run(_get_scan_id())
        assert scan_id, "No scan found"
        print(f"  Scan ID: {scan_id}")

        # 7. List records
        print("\n=== Step 7: Records ===")
        r7 = runner.invoke(app, ["records", scan_id], catch_exceptions=False)
        print(r7.output)

        # 8. Export in every format
        print("\n=== Step 8: Export ===")
        out_dir = Path("/tmp/es-e2e-exports")
        out_dir.mkdir(exist_ok=True)
        for fmt in ["json", "csv", "html", "pdf", "xlsx", "markdown", "sarif"]:
            ext = "md" if fmt == "markdown" else fmt
            out = out_dir / f"report.{ext}"
            r8 = runner.invoke(app, ["export", scan_id, "--format", fmt, "--out", str(out)], catch_exceptions=False)
            print(f"  {fmt}: exit={r8.exit_code}, exists={out.exists()}, size={out.stat().st_size if out.exists() else 0}")
            assert out.exists(), f"{fmt} export did not produce file"
            assert out.stat().st_size > 0

        # 9. Audit log
        print("\n=== Step 9: Audit log ===")
        r9 = runner.invoke(app, ["audit"], catch_exceptions=False)
        print(r9.output)

    # 10. Verify exports don't contain plaintext passwords
    print("\n=== Step 10: Verify redaction ===")
    for f in out_dir.iterdir():
        if f.suffix in [".json", ".csv", ".html", ".md"]:
            content = f.read_text()
            assert "supersecret123" not in content, f"Plaintext password leaked in {f.name}!"
            print(f"  {f.name}: clean (no plaintext)")

    print("\n=== ALL CHECKS PASSED ===")


if __name__ == "__main__":
    main()
