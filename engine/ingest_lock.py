#!/usr/bin/env python3
"""Bloqueo exclusivo de la ingesta (graph_import.py y revision.py).

Evita dos pasadas simultáneas sobre el mismo cases/ y storage/cases.db. Usa un bloqueo del sistema
operativo sobre storage/ingest.lock (msvcrt en Windows, fcntl en Linux/macOS): si el proceso muere,
el sistema libera el bloqueo y no quedan bloqueos huérfanos. El archivo solo guarda PID y hora de
inicio para diagnóstico; su mera existencia no bloquea.
"""
from __future__ import annotations

import os
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

LOCK_NAME = "ingest.lock"
LOCKED_EXIT_CODE = 3


class IngestLocked(RuntimeError):
    """Otra ingesta tiene el bloqueo."""


def lock_path_for(db_path: Path) -> Path:
    """El bloqueo vive junto a la base de datos que protege."""
    return Path(db_path).resolve().parent / LOCK_NAME


def _try_lock(handle) -> bool:
    handle.seek(0)
    if os.name == "nt":
        import msvcrt
        try:
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            return True
        except OSError:
            return False
    import fcntl
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


def _unlock(handle) -> None:
    handle.seek(0)
    if os.name == "nt":
        import msvcrt
        try:
            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
    else:
        import fcntl
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _holder(path: Path) -> str:
    # El byte 0 está bloqueado por el titular (Windows impide leerlo): el diagnóstico empieza en el byte 1.
    try:
        with open(path, "rb") as stream:
            stream.seek(1)
            text = stream.read(512).decode("utf-8", "replace").strip("\x00 \r\n")
    except OSError:
        return "desconocido"
    return text.replace("\n", " ") or "desconocido"


@contextmanager
def ingest_lock(db_path: Path, owner: str):
    """Toma el bloqueo o lanza IngestLocked con los datos del proceso que lo tiene."""
    path = lock_path_for(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(path, "a+", encoding="utf-8")
    try:
        if not _try_lock(handle):
            raise IngestLocked(f"otra ingesta está en curso ({_holder(path)}); bloqueo: {path}")
        # Byte 0 bloqueado en Windows: la información de diagnóstico va a partir del byte 1.
        handle.seek(1)
        handle.truncate()
        started = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        handle.write(f"pid={os.getpid()} script={owner} inicio_utc={started}\n")
        handle.flush()
        try:
            yield path
        finally:
            _unlock(handle)
    finally:
        handle.close()
