"""Per-invocation CLI state: lazily loaded config, logging and database."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path

import typer

from vet.core.config import Config, load_config
from vet.core.logging import setup_logging
from vet.storage.db import Database


@dataclass
class CliState:
    config_path: Path | None = None
    _config: Config | None = field(default=None, init=False, repr=False)
    _db: Database | None = field(default=None, init=False, repr=False)

    @property
    def config(self) -> Config:
        if self._config is None:
            self._config = load_config(self.config_path)
            setup_logging(self._config.logging.level, self._config.logging.file)
            logging.getLogger("vet").debug("config loaded: %s", self._config.redacted())
        return self._config

    @property
    def db(self) -> Database:
        if self._db is None:
            self._db = Database(self.config.storage.db_path)
        return self._db


def get_state(ctx: typer.Context) -> CliState:
    if not isinstance(ctx.obj, CliState):
        ctx.obj = CliState()
    return ctx.obj
