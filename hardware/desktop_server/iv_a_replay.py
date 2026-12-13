"""Persistent IV-A boot-counter replay protection."""

import json
import os
import tempfile

MAX_SAFE_JSON_INTEGER = 9007199254740991
from pathlib import Path


BOOT_STATE_FILE = Path(
    os.getenv("BOOT_STATE_FILE", "boot_counter_state.json")
)


def load_boot_state(path=BOOT_STATE_FILE):
    path = Path(path)

    if not path.exists():
        return {}

    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise RuntimeError(f"Cannot safely load boot state: {exc}") from exc

    if not isinstance(state, dict):
        raise RuntimeError("Boot state must be a JSON object")

    for device_id, counter in state.items():
        if (
            not isinstance(device_id, str)
            or not device_id
            or not isinstance(counter, int)
            or isinstance(counter, bool)
            or not 0 <= counter <= MAX_SAFE_JSON_INTEGER
        ):
            raise RuntimeError("Invalid boot-state entry")

    return state


def persist_boot_state(state, path=BOOT_STATE_FILE):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    fd, temporary_name = tempfile.mkstemp(
        prefix=path.name + ".",
        suffix=".tmp",
        dir=str(path.parent),
    )

    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(state, handle, separators=(",", ":"), sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())

        os.replace(temporary_name, path)

        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)

    except Exception:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise


def check_and_persist_boot_counter(
    device_id,
    boot_counter,
    path=BOOT_STATE_FILE,
):
    """Reject older boots; permit same-boot reconnects."""

    if not isinstance(device_id, str) or not device_id:
        raise ValueError("Invalid device identity")

    if (
        not isinstance(boot_counter, int)
        or isinstance(boot_counter, bool)
        or not 0 <= boot_counter <= MAX_SAFE_JSON_INTEGER
    ):
        raise ValueError("Invalid boot counter")

    state = load_boot_state(path)
    previous = state.get(device_id)

    if previous is not None and boot_counter < previous:
        raise ValueError("Replayed or stale boot counter")

    if previous is None or boot_counter > previous:
        state[device_id] = boot_counter
        persist_boot_state(state, path)

    return True
