from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from vunnel import provider, result, schema
from vunnel.utils import timer

from .parser import Parser

if TYPE_CHECKING:
    import datetime


@dataclass
class Config:
    runtime: provider.RuntimeConfig = field(
        default_factory=lambda: provider.RuntimeConfig(
            result_store=result.StoreStrategy.SQLITE,
            existing_results=result.ResultStatePolicy.DELETE_BEFORE_WRITE,
        ),
    )
    git_url: str = "https://github.com/rsturla/rhcve-osv-data.git"
    git_branch: str = "main"


class Provider(provider.Provider):
    __schema__ = schema.OSVSchema()
    __distribution_version__ = int(__schema__.major_version)

    def __init__(self, root: str, config: Config | None = None):
        if not config:
            config = Config()
        super().__init__(root, runtime_cfg=config.runtime)
        self.config = config

        self.logger.debug(f"config: {config}")

        self.parser = Parser(
            ws=self.workspace,
            logger=self.logger,
            git_url=config.git_url,
            git_branch=config.git_branch,
        )

        # this provider requires the previous state from former runs
        provider.disallow_existing_input_policy(config.runtime)

    @classmethod
    def name(cls) -> str:
        return "hummingbird"

    @classmethod
    def tags(cls) -> list[str]:
        return ["vulnerability", "os"]

    @classmethod
    def compatible_schema(cls, schema_version: str) -> schema.Schema | None:
        candidate = schema.OSVSchema(schema_version)
        if candidate.major_version == cls.__schema__.major_version:
            return candidate
        return None

    def update(self, last_updated: datetime.datetime | None) -> tuple[list[str], int]:
        with timer(self.name(), self.logger):
            with self.results_writer() as writer:
                for vuln_id, vuln_schema_version, record in self.parser.get():
                    vuln_schema = self.compatible_schema(vuln_schema_version)
                    if not vuln_schema:
                        self.logger.warning(
                            f"skipping {vuln_id} with schema version {vuln_schema_version} "
                            f"(incompatible with {self.__schema__.version})",
                        )
                        continue
                    writer.write(
                        identifier=os.path.join("hummingbird", vuln_id.lower()),
                        schema=vuln_schema,
                        payload=record,
                    )

            return self.parser.urls, len(writer)
