"""Provider-independent access to storage targets.

An adapter translates a handful of file operations into one kind of storage:
SFTP and S3 today, WebDAV, SCP or anything else later. This module owns the
order in which they happen and what counts as a complete copy; it knows no
protocol, no database and no web framework. The registered adapters are listed
in ``storage_adapters``.
"""

from __future__ import annotations

import secrets
import threading
from dataclasses import dataclass
from typing import Callable, Iterator


class StorageError(RuntimeError):
    """A target refused an operation or could not be reached; the text says why."""


class StorageStopped(StorageError):
    """The portal is shutting down."""


@dataclass(frozen=True)
class Field:
    """One value the operator has to enter for a target of this kind."""

    key: str
    label: str
    hint: str = ""
    # Encrypted like everything else, but never shown again; empty keeps the stored one.
    secret: bool = False
    required: bool = True
    default: str = ""
    placeholder: str = ""
    multiline: bool = False
    # (value, label) pairs turn the field into a selection.
    choices: tuple[tuple[str, str], ...] = ()
    # The label of a button that asks the target for this value, see StorageAdapter.detect.
    detect: str = ""


class StorageAdapter:
    """One kind of storage; subclass it and register it in ``storage_adapters``.

    An instance is one connection and a context manager. Paths are relative to
    the folder the target is configured for and use forward slashes. Every
    operation raises StorageError with a text for the operator.
    """

    key = ""
    title = ""
    help = ""
    fields: tuple[Field, ...] = ()
    # Whether the identity of the server is pinned before anything is sent to it.
    pinned = False

    def __init__(
        self, values: dict[str, str], *, pin: str = "", bandwidth_mbytes: int | None = None,
        stop: threading.Event | None = None,
    ):
        self.values = values
        self.pin = pin
        self.bandwidth_mbytes = bandwidth_mbytes
        self.stop = stop

    def __enter__(self) -> "StorageAdapter":
        return self

    def __exit__(self, *_details: object) -> None:
        return None

    # Configuration

    @classmethod
    def validated(cls, values: dict[str, str]) -> dict[str, str]:
        """Return the values in the form they are stored in; raise ValueError for unusable ones."""
        raise NotImplementedError

    @classmethod
    def address(cls, values: dict[str, str]) -> str:
        """Return where the target is, for display and without secrets."""
        raise NotImplementedError

    @classmethod
    def pin_subject(cls, values: dict[str, str]) -> tuple[str, ...]:
        """Return what a pinned identity belongs to; if it changes, the pin is void."""
        return ()

    @classmethod
    def fetch_pin(cls, values: dict[str, str]) -> str:
        """Ask the server for its identity, to be pinned by the operator."""
        raise NotImplementedError

    def detect(self, key: str, current: str) -> tuple[str, str]:
        """Ask the target for the value of a field; return it with a sentence for the operator.

        ``current`` is what the form holds now.
        """
        raise NotImplementedError

    # Operations

    def list_files(self, path: str = "") -> dict[str, int]:
        """Return every file below a folder with its size; a folder that does not exist is empty."""
        raise NotImplementedError

    def read_file(self, path: str) -> str:
        raise NotImplementedError

    def stream_file(self, path: str) -> Iterator[bytes]:
        """Yield a file in pieces, for one that does not fit into memory."""
        raise NotImplementedError

    def write_file(self, path: str, content: str) -> None:
        raise NotImplementedError

    def upload_file(self, source: str, path: str) -> None:
        raise NotImplementedError

    def upload_folder(self, source: str, path: str, exclude: str) -> None:
        """Copy a local folder with everything in it except the file ``exclude`` at its top.

        What already arrived in an earlier attempt must not be sent again.
        Symbolic links are left out.
        """
        raise NotImplementedError

    def download_folder(self, path: str, destination: str) -> None:
        """Copy a folder with everything in it into an empty local one."""
        raise NotImplementedError

    def delete_file(self, path: str) -> None:
        """Delete a file; one that is already gone counts as deleted."""
        raise NotImplementedError

    def move_folder(self, source: str, destination: str) -> None:
        """Rename a folder on the target. One that was moved in part is completed."""
        raise NotImplementedError

    def usage(self) -> int:
        """Return the bytes that lie in the folder of the target, whoever put them there."""
        return sum(self.list_files().values())

    def space(self) -> tuple[int, int] | None:
        """Return the total and the free bytes of the disk behind the target, or None if it does not tell."""
        return None

    def transfer_method(self) -> str:
        """Name the way folders are copied to this server if the adapter knows more than one, else ''."""
        return ""

    def delete_folder(self, path: str) -> None:
        """Delete a folder with its content; one that is already gone counts as deleted."""
        raise NotImplementedError


def store_folder(
    adapter: StorageAdapter, source: str, path: str, marker: str, expected: dict[str, int],
    reserve: Callable[[int], None] = lambda _needed: None,
) -> dict[str, int]:
    """Copy a finished backup and prove that it arrived; return what lies there now.

    The marker goes last: with it the copy counts as complete. A complete copy
    is never written again: this host may hold something else under its name by
    now, for example from a server that was taken over. ``reserve`` is asked for
    the bytes that are still missing there and raises if there is no room.
    """
    arrived = adapter.list_files(path)
    if marker in arrived:
        if arrived != expected:
            raise StorageError("Am Ziel liegt unter dieser Backup-ID bereits ein anderes Backup; es bleibt unverändert")
        return arrived
    reserve(max(0, sum(expected.values()) - sum(size for name, size in arrived.items() if name in expected)))
    adapter.upload_folder(source, path, marker)
    # Compared before the marker is there: a copy that is not whole must stay one that can be repeated.
    check_arrival(adapter.list_files(path), {name: size for name, size in expected.items() if name != marker})
    adapter.upload_file(f"{source}/{marker}", f"{path}/{marker}")
    arrived = adapter.list_files(path)
    check_arrival(arrived, expected)
    return arrived


def fetch_folder(adapter: StorageAdapter, path: str, destination: str, marker: str) -> dict[str, int]:
    """Bring a complete backup back from a target; return what it has to consist of."""
    expected = adapter.list_files(path)
    if marker not in expected:
        raise StorageError("Das Backup ist am Ziel nicht mehr vollständig")
    adapter.download_folder(path, destination)
    return expected


def check_arrival(arrived: dict[str, int], expected: dict[str, int]) -> None:
    wrong = [name for name, size in expected.items() if arrived.get(name) != size]
    if wrong:
        raise StorageError(f"{len(wrong)} Dateien kamen nicht vollständig an, zuerst {wrong[0]}")


def remove_folder(adapter: StorageAdapter, path: str, marker: str) -> None:
    """Delete a backup, the marker first: what an interrupted deletion leaves is no backup."""
    adapter.delete_file(f"{path}/{marker}")
    adapter.delete_folder(path)


def probe(adapter: StorageAdapter) -> None:
    """Write, list, read and delete a small file: everything RAVEN needs to be allowed to do."""
    folder = f"raven-test-{secrets.token_hex(8)}"
    content = secrets.token_hex(16)
    adapter.write_file(f"{folder}/test", content)
    try:
        if adapter.list_files(folder) != {"test": len(content)} or adapter.read_file(f"{folder}/test") != content:
            raise StorageError("Die Testdatei kam verändert zurück")
    finally:
        adapter.delete_folder(folder)
