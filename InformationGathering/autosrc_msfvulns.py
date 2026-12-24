# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Search Metasploit's CVE inventory using managed, non-shell tasks."""

from __future__ import annotations

import os
import re
from pathlib import Path

from utils import run_task as rt
from utils.storage import contained_path, private_directory

_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
_QUERY = (
    "SELECT r.name, v.name, h.address FROM hosts h, refs r, vulns v, "
    "vulns_refs vr WHERE vr.ref_id=r.id AND vr.vuln_id=v.id "
    "AND v.host_id=h.id"
)


def valid_cves(rows) -> list[str]:
    """Database reference text is data, never a Metasploit command program."""
    return sorted({row[0] for row in rows if row and isinstance(row[0], str)
                   and len(row[0]) <= 64 and _CVE.fullmatch(row[0])})


def main(resultsPath: str | Path | None = None) -> list[rt.ProcessRecord]:
    """Query the configured local MSF DB and schedule bounded search batches."""
    try:
        import psycopg2
    except ImportError:
        print("Metasploit database export requires psycopg2-binary; install the project requirements")
        return []
    try:
        port = int(os.environ.get("NETSPION_MSF_DB_PORT", "5432"))
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        print("NETSPION_MSF_DB_PORT must be a number between 1 and 65535")
        return []
    root = private_directory(rt.get_results_root())
    directory = private_directory(contained_path(resultsPath or root / "Active-IG" / "MSF", root))
    conn = psycopg2.connect(
        database=os.environ.get("NETSPION_MSF_DB_NAME", "msf"),
        user=os.environ.get("NETSPION_MSF_DB_USER", "msf"),
        password=os.environ.get("NETSPION_MSF_DB_PASSWORD"),
        host=os.environ.get("NETSPION_MSF_DB_HOST", "127.0.0.1"),
        port=port,
    )
    try:
        with conn.cursor() as cur:
            cur.execute(_QUERY)
            references = valid_cves(cur.fetchall())
    finally:
        conn.close()
    if not references:
        print("No canonical CVE references found in the selected Metasploit database")
        return []
    tasks = []
    for offset in range(0, len(references), 100):
        batch = references[offset:offset + 100]
        # Individual searches retain union semantics. All delimiters are
        # constants; every CVE identifier passed a full-match validation.
        program = ";".join("search cve:" + reference[4:] for reference in batch) + ";exit"
        suffix = "" if offset == 0 else f"_{offset // 100 + 1:03d}"
        tasks.append(rt.runBackground([
            "msfconsole", "-q", "-x", program,
            "-o", str(directory / f"searchVulns{suffix}.txt"),
        ], str(directory)))
    print(f"Scheduled {len(tasks)} Metasploit search task(s); use check_processes to monitor")
    return tasks
