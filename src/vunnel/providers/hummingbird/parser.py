from __future__ import annotations

import os
from typing import TYPE_CHECKING, Any

import orjson

if TYPE_CHECKING:
    import logging
    from collections.abc import Generator

    from vunnel.workspace import Workspace

from vunnel.providers.alma.git import GitWrapper


class Parser:
    _namespace_ = "hummingbird"

    # Subdirectories in the OSV repo containing Hummingbird records.
    _advisory_path_ = os.path.join("redhat", "hummingbird")
    _osidb_path_ = "hummingbird-1"

    def __init__(
        self,
        ws: Workspace,
        logger: logging.Logger,
        git_url: str = "https://github.com/rsturla/rhcve-osv-data.git",
        git_branch: str = "main",
    ):
        self.workspace = ws
        self.git_url = git_url
        self.git_branch = git_branch
        self.urls = [self.git_url]
        self.logger = logger

        checkout_dest = os.path.join(self.workspace.input_path, "osv-data")
        self.git_wrapper = GitWrapper(
            source=self.git_url,
            branch=self.git_branch,
            checkout_dest=checkout_dest,
            logger=self.logger,
        )
        self.checkout_dest = checkout_dest

    def _load_dir(self, path: str) -> Generator[dict[str, Any]]:
        if not os.path.isdir(path):
            self.logger.debug(f"directory not found, skipping: {path}")
            return

        for root, dirs, files in os.walk(path):
            dirs.sort()
            for file in sorted(files):
                if not file.endswith(".json"):
                    continue
                full_path = os.path.join(root, file)
                try:
                    with open(full_path, encoding="utf-8") as f:
                        yield orjson.loads(f.read())
                except Exception:
                    self.logger.warning(f"failed to parse {full_path}", exc_info=True)

    def _normalize(self, vuln_entry: dict[str, Any]) -> tuple[str, str, dict[str, Any]]:
        vuln_id = vuln_entry["id"]
        vuln_schema = vuln_entry.get("schema_version", "1.7.5")

        if "database_specific" not in vuln_entry:
            vuln_entry["database_specific"] = {}
        if "anchore" not in vuln_entry["database_specific"]:
            vuln_entry["database_specific"]["anchore"] = {}
        vuln_entry["database_specific"]["anchore"]["record_type"] = "advisory"

        return vuln_id, vuln_schema, vuln_entry

    def get(self) -> Generator[tuple[str, str, dict[str, Any]]]:
        self.git_wrapper.delete_repo()
        self.git_wrapper.clone_repo()

        seen: set[str] = set()

        # Advisory-sourced records (fixed CVEs) — walk all version subdirs.
        advisory_dir = os.path.join(self.checkout_dest, self._advisory_path_)
        for vuln_entry in self._load_dir(advisory_dir):
            vuln_id, schema_ver, record = self._normalize(vuln_entry)
            if vuln_id not in seen:
                seen.add(vuln_id)
                yield vuln_id, schema_ver, record

        # OSIDB-sourced records (unfixed CVEs).
        osidb_dir = os.path.join(self.checkout_dest, self._osidb_path_)
        for vuln_entry in self._load_dir(osidb_dir):
            vuln_id, schema_ver, record = self._normalize(vuln_entry)
            if vuln_id not in seen:
                seen.add(vuln_id)
                yield vuln_id, schema_ver, record

        self.logger.info(f"loaded {len(seen)} unique vulnerability records for {self._namespace_}")
