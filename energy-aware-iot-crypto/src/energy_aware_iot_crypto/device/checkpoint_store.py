"""Transactional persistent storage for checkpoints, counters and rekey state.

SQLite provides atomic local persistence. It does NOT provide hardware-backed
rollback resistance if an attacker can restore the complete database file.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from threading import RLock
from contextlib import contextmanager


_MAX_UINT64 = (1 << 64) - 1


class CheckpointVersionStore:
    """Maintain persistent device counters, checkpoints and rekey journals."""

    def __init__(self, database_path: str) -> None:
        if not isinstance(database_path, str) or not database_path:
            raise ValueError("database_path must be a non-empty string")

        self._path = Path(database_path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()

        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS checkpoint_versions (
                    device_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    version INTEGER NOT NULL CHECK(version >= 0),
                    payload BLOB,
                    PRIMARY KEY (device_id, session_id)
                )
                """
            )

            columns = {
                row[1]
                for row in connection.execute(
                    "PRAGMA table_info(checkpoint_versions)"
                ).fetchall()
            }
            if "payload" not in columns:
                connection.execute(
                    "ALTER TABLE checkpoint_versions ADD COLUMN payload BLOB"
                )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS rekey_transactions (
                    device_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    last_counter BLOB NOT NULL,
                    active_counter BLOB,
                    nonce BLOB,
                    phase TEXT,
                    payload BLOB,
                    PRIMARY KEY (device_id, session_id)
                )
                """
            )

            # Device-level counters deliberately do not include session_id.
            # They therefore continue across new sessions and restarts.
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS persistent_counters (
                    device_id TEXT NOT NULL,
                    counter_name TEXT NOT NULL,
                    counter_value BLOB NOT NULL,
                    PRIMARY KEY (device_id, counter_name)
                )
                """
            )


            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS recovery_policies (
                    device_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    effective_epoch BLOB NOT NULL,
                    max_recovery_depth INTEGER NOT NULL
                        CHECK(max_recovery_depth > 0),
                    PRIMARY KEY (device_id, session_id, effective_epoch)
                )
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS recovery_epochs (
                    device_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    committed_epoch BLOB NOT NULL,
                    PRIMARY KEY (device_id, session_id)
                )
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS bootstrap_sessions (
                    device_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    envelope BLOB NOT NULL,
                    PRIMARY KEY (device_id, session_id)
                )
                """
            )


            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS invalidated_sessions (
                    device_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    PRIMARY KEY (device_id, session_id)
                )
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS partial_rekey_energy_events (
                    device_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    device_counter BLOB NOT NULL,
                    controller_counter BLOB NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0
                        CHECK(consumed IN (0, 1)),
                    PRIMARY KEY (
                        device_id, session_id,
                        device_counter, controller_counter
                    )
                )
                """
            )

        with self._transaction() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS runtime_report_freshness (
                    device_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    last_sequence BLOB NOT NULL,
                    last_epoch BLOB NOT NULL,
                    PRIMARY KEY (device_id, session_id)
                )
                """
            )

    def _connect(self):
        connection = sqlite3.connect(
            str(self._path),
            timeout=30.0,
            isolation_level=None,
        )
        connection.execute("PRAGMA synchronous = FULL")
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    @contextmanager
    def _transaction(self):
        with self._lock:
            connection = self._connect()
            try:
                connection.execute("BEGIN IMMEDIATE")
                yield connection
                connection.execute("COMMIT")
            except Exception:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                raise
            finally:
                connection.close()

    @staticmethod
    def _validate_identity(device_id: str, session_id: str) -> None:
        if not isinstance(device_id, str) or not device_id:
            raise ValueError("device_id must be non-empty")
        if not isinstance(session_id, str) or not session_id:
            raise ValueError("session_id must be non-empty")

    @staticmethod
    def _validate_version(version: int) -> None:
        if (
            not isinstance(version, int)
            or isinstance(version, bool)
            or not 0 <= version < (1 << 63)
        ):
            raise ValueError(
                "version must be a non-negative signed 64-bit integer"
            )

    @staticmethod
    def _validate_payload(payload: bytes) -> None:
        if not isinstance(payload, bytes) or not payload:
            raise ValueError("payload must be non-empty bytes")

    @staticmethod
    def _validate_counter(counter: int) -> None:
        if (
            not isinstance(counter, int)
            or isinstance(counter, bool)
            or not 0 <= counter <= _MAX_UINT64
        ):
            raise ValueError("counter must be an unsigned 64-bit integer")

    @staticmethod
    def _encode_counter(counter: int) -> bytes:
        CheckpointVersionStore._validate_counter(counter)
        return counter.to_bytes(8, byteorder="big", signed=False)

    @staticmethod
    def _decode_counter(value: bytes) -> int:
        raw = bytes(value)
        if len(raw) != 8:
            raise ValueError("stored counter has an invalid encoding")
        return int.from_bytes(raw, byteorder="big", signed=False)

    @staticmethod
    def _validate_counter_name(counter_name: str) -> None:
        if (
            not isinstance(counter_name, str)
            or not counter_name
            or len(counter_name) > 64
        ):
            raise ValueError("counter_name must contain 1 to 64 characters")

    # ------------------------------------------------------------------
    # IV-F: durable server-side recovery epoch
    # ------------------------------------------------------------------

    def get_runtime_report_freshness(
        self,
        device_id: str,
        session_id: str,
    ) -> tuple:
        """Restore the last accepted authenticated report state."""
        self._validate_identity(device_id, session_id)

        with self._lock:
            connection = self._connect()
            try:
                row = connection.execute(
                    """
                    SELECT last_sequence, last_epoch
                    FROM runtime_report_freshness
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (device_id, session_id),
                ).fetchone()
            finally:
                connection.close()

        if row is None:
            return (-1, 0)

        return (
            self._decode_counter(row[0]),
            self._decode_counter(row[1]),
        )

    def accept_runtime_report_freshness(
        self,
        device_id: str,
        session_id: str,
        sequence: int,
        epoch: int,
    ) -> None:
        """Atomically commit freshness after report authentication."""
        self._validate_identity(device_id, session_id)
        self._validate_counter(sequence)
        self._validate_counter(epoch)

        with self._transaction() as connection:
            invalidated = connection.execute(
                """
                SELECT 1 FROM invalidated_sessions
                WHERE device_id = ? AND session_id = ?
                """,
                (device_id, session_id),
            ).fetchone()

            if invalidated is not None:
                raise ValueError("runtime report session is invalidated")

            row = connection.execute(
                """
                SELECT last_sequence, last_epoch
                FROM runtime_report_freshness
                WHERE device_id = ? AND session_id = ?
                """,
                (device_id, session_id),
            ).fetchone()

            if row is not None:
                previous_sequence = self._decode_counter(row[0])
                previous_epoch = self._decode_counter(row[1])

                if sequence <= previous_sequence:
                    raise ValueError("stale persistent runtime report")

                if epoch < previous_epoch:
                    raise ValueError(
                        "persistent runtime report epoch moved backwards"
                    )

                connection.execute(
                    """
                    UPDATE runtime_report_freshness
                    SET last_sequence = ?, last_epoch = ?
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (
                        self._encode_counter(sequence),
                        self._encode_counter(epoch),
                        device_id,
                        session_id,
                    ),
                )
            else:
                connection.execute(
                    """
                    INSERT INTO runtime_report_freshness
                        (device_id, session_id, last_sequence, last_epoch)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        device_id,
                        session_id,
                        self._encode_counter(sequence),
                        self._encode_counter(epoch),
                    ),
                )

    def initialize_recovery_epoch(
        self, device_id: str, session_id: str, initial_epoch: int
    ) -> int:
        """Initialize once; on restart return the already committed epoch."""
        self._validate_identity(device_id, session_id)
        self._validate_counter(initial_epoch)

        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT committed_epoch
                FROM recovery_epochs
                WHERE device_id = ? AND session_id = ?
                """,
                (device_id, session_id),
            ).fetchone()

            if row is not None:
                return self._decode_counter(row[0])

            connection.execute(
                """
                INSERT INTO recovery_epochs
                    (device_id, session_id, committed_epoch)
                VALUES (?, ?, ?)
                """,
                (
                    device_id,
                    session_id,
                    self._encode_counter(initial_epoch),
                ),
            )
            return initial_epoch

    def get_recovery_epoch(self, device_id: str, session_id: str) -> int:
        """Read the durable server-side committed epoch."""
        self._validate_identity(device_id, session_id)

        with self._lock:
            connection = self._connect()
            try:
                row = connection.execute(
                    """
                    SELECT committed_epoch
                    FROM recovery_epochs
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (device_id, session_id),
                ).fetchone()
            finally:
                connection.close()

        if row is None:
            raise ValueError("durable recovery epoch is not initialized")
        return self._decode_counter(row[0])


    # ------------------------------------------------------------------
    # IV-F: durable epoch-indexed recovery policy history
    # ------------------------------------------------------------------

    def get_recovery_policy_history(
        self, device_id: str, session_id: str
    ) -> tuple:
        """Return durable (effective_policy_epoch, maximum_depth) entries."""
        self._validate_identity(device_id, session_id)

        with self._lock:
            connection = self._connect()
            try:
                rows = connection.execute(
                    """
                    SELECT effective_epoch, max_recovery_depth
                    FROM recovery_policies
                    WHERE device_id = ? AND session_id = ?
                    ORDER BY effective_epoch
                    """,
                    (device_id, session_id),
                ).fetchall()
            finally:
                connection.close()

        return tuple(
            (self._decode_counter(row[0]), int(row[1]))
            for row in rows
        )

    def record_recovery_policy(
        self,
        device_id: str,
        session_id: str,
        effective_epoch: int,
        max_recovery_depth: int,
    ) -> None:
        """Append one authenticated policy version; identical retries are safe."""
        self._validate_identity(device_id, session_id)
        self._validate_counter(effective_epoch)

        if (
            not isinstance(max_recovery_depth, int)
            or isinstance(max_recovery_depth, bool)
            or not 1 <= max_recovery_depth < (1 << 63)
        ):
            raise ValueError("max_recovery_depth must be a positive SQLite integer")

        encoded_epoch = self._encode_counter(effective_epoch)

        with self._transaction() as connection:
            rows = connection.execute(
                """
                SELECT effective_epoch, max_recovery_depth
                FROM recovery_policies
                WHERE device_id = ? AND session_id = ?
                ORDER BY effective_epoch
                """,
                (device_id, session_id),
            ).fetchall()

            for stored_epoch, stored_depth in rows:
                decoded = self._decode_counter(stored_epoch)
                if decoded == effective_epoch:
                    if int(stored_depth) != max_recovery_depth:
                        raise ValueError(
                            "conflicting recovery policy at an existing epoch"
                        )
                    return

            if rows and effective_epoch <= self._decode_counter(rows[-1][0]):
                raise ValueError("recovery policy epochs must increase")

            connection.execute(
                """
                INSERT INTO recovery_policies
                    (device_id, session_id, effective_epoch, max_recovery_depth)
                VALUES (?, ?, ?, ?)
                """,
                (
                    device_id,
                    session_id,
                    encoded_epoch,
                    max_recovery_depth,
                ),
            )

    # ------------------------------------------------------------------
    # IV-A: persistent initialization and session counters
    # ------------------------------------------------------------------

    def get_persistent_counter(
        self,
        device_id: str,
        counter_name: str,
    ) -> int:
        """Read a device-level counter; an uninitialized counter is zero."""
        if not isinstance(device_id, str) or not device_id:
            raise ValueError("device_id must be non-empty")
        self._validate_counter_name(counter_name)

        with self._lock:
            connection = self._connect()
            try:
                row = connection.execute(
                    """
                    SELECT counter_value
                    FROM persistent_counters
                    WHERE device_id = ? AND counter_name = ?
                    """,
                    (device_id, counter_name),
                ).fetchone()
            finally:
                connection.close()

        return 0 if row is None else self._decode_counter(row[0])

    def advance_persistent_counter(
        self,
        device_id: str,
        counter_name: str,
        *,
        expected_value: int,
        new_value: int,
    ) -> None:
        """Atomically advance a device-level counter using compare-and-swap."""
        if not isinstance(device_id, str) or not device_id:
            raise ValueError("device_id must be non-empty")
        self._validate_counter_name(counter_name)
        self._validate_counter(expected_value)
        self._validate_counter(new_value)

        if new_value != expected_value + 1:
            raise ValueError("new_value must equal expected_value + 1")

        encoded = self._encode_counter(new_value)

        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT counter_value
                FROM persistent_counters
                WHERE device_id = ? AND counter_name = ?
                """,
                (device_id, counter_name),
            ).fetchone()

            current = 0 if row is None else self._decode_counter(row[0])
            if current != expected_value:
                raise ValueError("persistent counter is stale or out of sequence")

            if row is None:
                connection.execute(
                    """
                    INSERT INTO persistent_counters
                        (device_id, counter_name, counter_value)
                    VALUES (?, ?, ?)
                    """,
                    (device_id, counter_name, encoded),
                )
            else:
                connection.execute(
                    """
                    UPDATE persistent_counters
                    SET counter_value = ?
                    WHERE device_id = ? AND counter_name = ?
                    """,
                    (encoded, device_id, counter_name),
                )

    def allocate_persistent_counter(
        self,
        device_id: str,
        counter_name: str,
    ) -> int:
        """Atomically consume and return the next device-level counter."""
        if not isinstance(device_id, str) or not device_id:
            raise ValueError("device_id must be non-empty")
        self._validate_counter_name(counter_name)

        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT counter_value
                FROM persistent_counters
                WHERE device_id = ? AND counter_name = ?
                """,
                (device_id, counter_name),
            ).fetchone()

            current = 0 if row is None else self._decode_counter(row[0])
            if current == _MAX_UINT64:
                raise OverflowError("persistent counter exhausted")

            new_value = current + 1
            encoded = self._encode_counter(new_value)

            if row is None:
                connection.execute(
                    """
                    INSERT INTO persistent_counters
                        (device_id, counter_name, counter_value)
                    VALUES (?, ?, ?)
                    """,
                    (device_id, counter_name, encoded),
                )
            else:
                connection.execute(
                    """
                    UPDATE persistent_counters
                    SET counter_value = ?
                    WHERE device_id = ? AND counter_name = ?
                    """,
                    (encoded, device_id, counter_name),
                )

        return new_value

    def allocate_initialization_counter(self, device_id: str) -> int:
        """Allocate the next persistent device initialization counter."""
        return self.allocate_persistent_counter(device_id, "initialization")

    def allocate_session_counter(self, device_id: str) -> int:
        """Allocate the next persistent device session counter."""
        return self.allocate_persistent_counter(device_id, "session")

    # ------------------------------------------------------------------
    # Existing versioned checkpoint API
    # ------------------------------------------------------------------

    def get_version(self, device_id: str, session_id: str) -> int:
        self._validate_identity(device_id, session_id)

        with self._lock:
            connection = self._connect()
            try:
                row = connection.execute(
                    """
                    SELECT version
                    FROM checkpoint_versions
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (device_id, session_id),
                ).fetchone()
            finally:
                connection.close()

        return 0 if row is None else int(row[0])

    def invalidate_sessions(
        self, device_sessions, reason: str, new_sessions=()
    ) -> None:
        """Atomically invalidate existing sessions without deleting state."""
        if not isinstance(reason, str) or not reason:
            raise ValueError("invalidation reason must be non-empty")

        pairs = tuple(device_sessions)
        if not pairs:
            raise ValueError("at least one session must be invalidated")

        for device_id, session_id in pairs:
            self._validate_identity(device_id, session_id)

        if len(set(pairs)) != len(pairs):
            raise ValueError("duplicate session invalidation request")

        targets = tuple(new_sessions)
        for device_id, session_id in targets:
            self._validate_identity(device_id, session_id)

        if len(set(targets)) != len(targets):
            raise ValueError("duplicate fresh-session target")

        if set(pairs) & set(targets):
            raise ValueError("old and new session identities must differ")

        with self._transaction() as connection:
            # Validate every proposed new namespace before invalidating
            # any old session. All checks and invalidations are atomic.
            for device_id, session_id in targets:
                checks = (
                    ("bootstrap_sessions", "device_id", "session_id"),
                    ("checkpoint_versions", "device_id", "session_id"),
                    ("rekey_transactions", "device_id", "session_id"),
                    ("recovery_epochs", "device_id", "session_id"),
                    ("recovery_policies", "device_id", "session_id"),
                    ("partial_rekey_energy_events", "device_id", "session_id"),
                    ("invalidated_sessions", "device_id", "session_id"),
                )
                for table, device_column, session_column in checks:
                    row = connection.execute(
                        "SELECT 1 FROM {} WHERE {} = ? AND {} = ? LIMIT 1"
                        .format(table, device_column, session_column),
                        (device_id, session_id),
                    ).fetchone()
                    if row is not None:
                        raise RuntimeError(
                            "proposed fresh session namespace is already "
                            "used: {} / {}".format(device_id, session_id)
                        )

            for device_id, session_id in pairs:
                row = connection.execute(
                    """
                    SELECT 1 FROM bootstrap_sessions
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (device_id, session_id),
                ).fetchone()
                if row is None:
                    raise RuntimeError(
                        "cannot invalidate a session without a persisted "
                        "bootstrap record: {}".format(session_id)
                    )

            connection.executemany(
                """
                INSERT OR IGNORE INTO invalidated_sessions
                    (device_id, session_id, reason)
                VALUES (?, ?, ?)
                """,
                [
                    (device_id, session_id, reason)
                    for device_id, session_id in pairs
                ],
            )

    def invalidate_session(
        self, device_id: str, session_id: str, reason: str
    ) -> None:
        """Compatibility wrapper for a single existing session."""
        self.invalidate_sessions(((device_id, session_id),), reason)

    def is_session_invalidated(
        self, device_id: str, session_id: str
    ) -> bool:
        """Return whether a durable invalidation marker exists."""
        self._validate_identity(device_id, session_id)

        with self._lock:
            connection = self._connect()
            try:
                row = connection.execute(
                    """
                    SELECT 1 FROM invalidated_sessions
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (device_id, session_id),
                ).fetchone()
            finally:
                connection.close()

        return row is not None

    def get_bootstrap_session(
        self, device_id: str, session_id: str
    ):
        """Return the immutable encrypted bootstrap-session envelope."""
        self._validate_identity(device_id, session_id)

        with self._lock:
            connection = self._connect()
            try:
                row = connection.execute(
                    """
                    SELECT envelope
                    FROM bootstrap_sessions
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (device_id, session_id),
                ).fetchone()
            finally:
                connection.close()

        return None if row is None else bytes(row[0])

    def save_bootstrap_session_if_absent(
        self, device_id: str, session_id: str, envelope: bytes
    ) -> bytes:
        """Insert once and return the winning envelope, including on races."""
        self._validate_identity(device_id, session_id)
        self._validate_payload(envelope)

        with self._transaction() as connection:
            connection.execute(
                """
                INSERT OR IGNORE INTO bootstrap_sessions
                    (device_id, session_id, envelope)
                VALUES (?, ?, ?)
                """,
                (device_id, session_id, envelope),
            )
            row = connection.execute(
                """
                SELECT envelope
                FROM bootstrap_sessions
                WHERE device_id = ? AND session_id = ?
                """,
                (device_id, session_id),
            ).fetchone()

            if row is None:
                raise RuntimeError(
                    "bootstrap session insertion did not produce a record"
                )
            return bytes(row[0])

    def get_checkpoint(self, device_id: str, session_id: str):
        self._validate_identity(device_id, session_id)

        with self._lock:
            connection = self._connect()
            try:
                row = connection.execute(
                    """
                    SELECT version, payload
                    FROM checkpoint_versions
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (device_id, session_id),
                ).fetchone()
            finally:
                connection.close()

        if row is None:
            return None

        payload = None if row[1] is None else bytes(row[1])
        return int(row[0]), payload

    def advance_version(
        self,
        device_id: str,
        session_id: str,
        *,
        expected_version: int,
        new_version: int,
    ) -> None:
        self._validate_identity(device_id, session_id)
        self._validate_version(expected_version)
        self._validate_version(new_version)

        if new_version != expected_version + 1:
            raise ValueError("new_version must be exactly expected_version + 1")

        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT version
                FROM checkpoint_versions
                WHERE device_id = ? AND session_id = ?
                """,
                (device_id, session_id),
            ).fetchone()

            current = 0 if row is None else int(row[0])
            if current != expected_version:
                raise ValueError("checkpoint version is stale or out of sequence")

            if row is None:
                connection.execute(
                    """
                    INSERT INTO checkpoint_versions
                        (device_id, session_id, version, payload)
                    VALUES (?, ?, ?, NULL)
                    """,
                    (device_id, session_id, new_version),
                )
            else:
                connection.execute(
                    """
                    UPDATE checkpoint_versions
                    SET version = ?
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (new_version, device_id, session_id),
                )

    def save_checkpoint(
        self,
        device_id: str,
        session_id: str,
        *,
        expected_version: int,
        new_version: int,
        payload: bytes,
    ) -> None:
        self._validate_identity(device_id, session_id)
        self._validate_version(expected_version)
        self._validate_version(new_version)
        self._validate_payload(payload)

        if new_version != expected_version + 1:
            raise ValueError("new_version must be exactly expected_version + 1")

        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT version
                FROM checkpoint_versions
                WHERE device_id = ? AND session_id = ?
                """,
                (device_id, session_id),
            ).fetchone()

            current = 0 if row is None else int(row[0])
            if current != expected_version:
                raise ValueError("checkpoint version is stale or out of sequence")

            if row is None:
                connection.execute(
                    """
                    INSERT INTO checkpoint_versions
                        (device_id, session_id, version, payload)
                    VALUES (?, ?, ?, ?)
                    """,
                    (device_id, session_id, new_version, payload),
                )
            else:
                connection.execute(
                    """
                    UPDATE checkpoint_versions
                    SET version = ?, payload = ?
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (new_version, payload, device_id, session_id),
                )

    # ------------------------------------------------------------------
    # Existing durable rekey transaction API
    # ------------------------------------------------------------------

    @staticmethod
    def _validate_rekey_counter(counter: int) -> None:
        CheckpointVersionStore._validate_counter(counter)

    @staticmethod
    def _encode_rekey_counter(counter: int) -> bytes:
        return CheckpointVersionStore._encode_counter(counter)

    @staticmethod
    def _validate_rekey_fields(nonce: bytes, phase: str, payload: bytes) -> None:
        if not isinstance(nonce, bytes) or len(nonce) != 12:
            raise ValueError("nonce must be exactly 12 bytes")
        if not isinstance(phase, str) or not phase:
            raise ValueError("phase must be a non-empty string")
        if not isinstance(payload, bytes) or not payload:
            raise ValueError("payload must be non-empty bytes")

    def get_rekey_transaction(self, device_id: str, session_id: str):
        self._validate_identity(device_id, session_id)

        with self._lock:
            connection = self._connect()
            try:
                row = connection.execute(
                    """
                    SELECT last_counter, active_counter, nonce, phase, payload
                    FROM rekey_transactions
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (device_id, session_id),
                ).fetchone()
            finally:
                connection.close()

        if row is None:
            return {"last_counter": 0, "active": None}

        last_counter = self._decode_counter(row[0])
        active = None
        if row[1] is not None:
            active = {
                "counter": self._decode_counter(row[1]),
                "nonce": bytes(row[2]),
                "phase": row[3],
                "payload": bytes(row[4]),
            }

        return {"last_counter": last_counter, "active": active}

    def begin_rekey_transaction(
        self,
        device_id: str,
        session_id: str,
        *,
        counter: int,
        nonce: bytes,
        phase: str,
        payload: bytes,
    ) -> None:
        self._validate_identity(device_id, session_id)
        self._validate_rekey_counter(counter)
        self._validate_rekey_fields(nonce, phase, payload)

        counter_blob = self._encode_rekey_counter(counter)

        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT last_counter, active_counter
                FROM rekey_transactions
                WHERE device_id = ? AND session_id = ?
                """,
                (device_id, session_id),
            ).fetchone()

            last_counter = 0 if row is None else self._decode_counter(row[0])

            if row is not None and row[1] is not None:
                raise ValueError("a rekey transaction is already active")
            if last_counter >= _MAX_UINT64 or counter != last_counter + 1:
                raise ValueError("rekey counter is stale or out of sequence")

            if row is None:
                connection.execute(
                    """
                    INSERT INTO rekey_transactions
                        (device_id, session_id, last_counter, active_counter,
                         nonce, phase, payload)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        device_id, session_id, counter_blob, counter_blob,
                        nonce, phase, payload,
                    ),
                )
            else:
                connection.execute(
                    """
                    UPDATE rekey_transactions
                    SET last_counter = ?, active_counter = ?, nonce = ?,
                        phase = ?, payload = ?
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (
                        counter_blob, counter_blob, nonce, phase, payload,
                        device_id, session_id,
                    ),
                )

    def create_counter_and_begin_rekey_transaction(
        self,
        device_id: str,
        session_id: str,
        *,
        counter_name: str,
        phase: str,
        request_factory,
        request_encoder,
    ):
        """Atomically allocate a counter, create a request and journal it.

        The request factory and encoder execute inside the SQLite transaction.
        If either fails, both the counter allocation and journal creation roll
        back. The returned request is therefore durably journaled before it
        becomes visible to the caller.
        """
        self._validate_identity(device_id, session_id)
        self._validate_counter_name(counter_name)

        if not isinstance(phase, str) or not phase:
            raise ValueError("phase must be a non-empty string")
        if not callable(request_factory):
            raise TypeError("request_factory must be callable")
        if not callable(request_encoder):
            raise TypeError("request_encoder must be callable")

        with self._transaction() as connection:
            journal_row = connection.execute(
                """
                SELECT last_counter, active_counter
                FROM rekey_transactions
                WHERE device_id = ? AND session_id = ?
                """,
                (device_id, session_id),
            ).fetchone()

            if journal_row is not None and journal_row[1] is not None:
                raise ValueError("a rekey transaction is already active")

            counter_row = connection.execute(
                """
                SELECT counter_value
                FROM persistent_counters
                WHERE device_id = ? AND counter_name = ?
                """,
                (device_id, counter_name),
            ).fetchone()

            current = (
                0 if counter_row is None
                else self._decode_counter(counter_row[0])
            )
            if current >= _MAX_UINT64:
                raise OverflowError("persistent counter exhausted")

            next_counter = current + 1
            request = request_factory(next_counter)

            nonce = getattr(request, "nonce", None)
            payload = request_encoder(request)
            self._validate_rekey_fields(nonce, phase, payload)

            last_counter = (
                0 if journal_row is None
                else self._decode_counter(journal_row[0])
            )
            if next_counter <= last_counter:
                raise ValueError("rekey counter is stale or out of sequence")

            encoded = self._encode_counter(next_counter)

            if counter_row is None:
                connection.execute(
                    """
                    INSERT INTO persistent_counters
                        (device_id, counter_name, counter_value)
                    VALUES (?, ?, ?)
                    """,
                    (device_id, counter_name, encoded),
                )
            else:
                connection.execute(
                    """
                    UPDATE persistent_counters
                    SET counter_value = ?
                    WHERE device_id = ? AND counter_name = ?
                    """,
                    (encoded, device_id, counter_name),
                )

            if journal_row is None:
                connection.execute(
                    """
                    INSERT INTO rekey_transactions
                        (device_id, session_id, last_counter, active_counter,
                         nonce, phase, payload)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        device_id, session_id, encoded, encoded,
                        nonce, phase, payload,
                    ),
                )
            else:
                connection.execute(
                    """
                    UPDATE rekey_transactions
                    SET last_counter = ?, active_counter = ?, nonce = ?,
                        phase = ?, payload = ?
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (
                        encoded, encoded, nonce, phase, payload,
                        device_id, session_id,
                    ),
                )

        return request

    def allocate_counter_and_begin_rekey_transaction(
        self,
        device_id: str,
        session_id: str,
        *,
        counter_name: str,
        nonce: bytes,
        phase: str,
        payload: bytes,
    ) -> int:
        """Atomically allocate a persistent counter and begin its journal.

        The persistent counter is device-level and survives sessions.
        The journal is session-level; its counter must increase strictly,
        but may skip values consumed in earlier sessions.
        """
        self._validate_identity(device_id, session_id)
        self._validate_counter_name(counter_name)
        self._validate_rekey_fields(nonce, phase, payload)

        with self._transaction() as connection:
            counter_row = connection.execute(
                """
                SELECT counter_value
                FROM persistent_counters
                WHERE device_id = ? AND counter_name = ?
                """,
                (device_id, counter_name),
            ).fetchone()

            current = (
                0 if counter_row is None
                else self._decode_counter(counter_row[0])
            )
            if current >= _MAX_UINT64:
                raise OverflowError("persistent counter exhausted")

            next_counter = current + 1
            encoded = self._encode_counter(next_counter)

            journal_row = connection.execute(
                """
                SELECT last_counter, active_counter
                FROM rekey_transactions
                WHERE device_id = ? AND session_id = ?
                """,
                (device_id, session_id),
            ).fetchone()

            last_counter = (
                0 if journal_row is None
                else self._decode_counter(journal_row[0])
            )

            if journal_row is not None and journal_row[1] is not None:
                raise ValueError("a rekey transaction is already active")
            if next_counter <= last_counter:
                raise ValueError("rekey counter is stale or out of sequence")

            if counter_row is None:
                connection.execute(
                    """
                    INSERT INTO persistent_counters
                        (device_id, counter_name, counter_value)
                    VALUES (?, ?, ?)
                    """,
                    (device_id, counter_name, encoded),
                )
            else:
                connection.execute(
                    """
                    UPDATE persistent_counters
                    SET counter_value = ?
                    WHERE device_id = ? AND counter_name = ?
                    """,
                    (encoded, device_id, counter_name),
                )

            if journal_row is None:
                connection.execute(
                    """
                    INSERT INTO rekey_transactions
                        (device_id, session_id, last_counter, active_counter,
                         nonce, phase, payload)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        device_id, session_id, encoded, encoded,
                        nonce, phase, payload,
                    ),
                )
            else:
                connection.execute(
                    """
                    UPDATE rekey_transactions
                    SET last_counter = ?, active_counter = ?, nonce = ?,
                        phase = ?, payload = ?
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (
                        encoded, encoded, nonce, phase, payload,
                        device_id, session_id,
                    ),
                )

        return next_counter

    def accept_counter_allocate_and_begin_rekey_transaction(
        self,
        device_id: str,
        session_id: str,
        *,
        received_device_counter: int,
        device_counter_name: str,
        controller_counter_name: str,
        nonce: bytes,
        phase: str,
        payload: bytes,
    ) -> int:
        """Atomically accept the device counter, allocate the controller
        counter, and create the controller-side transaction journal.
        """
        self._validate_identity(device_id, session_id)
        self._validate_counter_name(device_counter_name)
        self._validate_counter_name(controller_counter_name)
        self._validate_counter(received_device_counter)
        self._validate_rekey_fields(nonce, phase, payload)

        if received_device_counter == 0:
            raise ValueError("received device counter must be non-zero")
        if device_counter_name == controller_counter_name:
            raise ValueError("device and controller counter names must differ")

        with self._transaction() as connection:
            device_row = connection.execute(
                """
                SELECT counter_value
                FROM persistent_counters
                WHERE device_id = ? AND counter_name = ?
                """,
                (device_id, device_counter_name),
            ).fetchone()

            last_device_counter = (
                0 if device_row is None
                else self._decode_counter(device_row[0])
            )
            if received_device_counter <= last_device_counter:
                raise ValueError("device partial-rekey counter is stale or replayed")

            controller_row = connection.execute(
                """
                SELECT counter_value
                FROM persistent_counters
                WHERE device_id = ? AND counter_name = ?
                """,
                (device_id, controller_counter_name),
            ).fetchone()

            last_controller_counter = (
                0 if controller_row is None
                else self._decode_counter(controller_row[0])
            )
            if last_controller_counter >= _MAX_UINT64:
                raise OverflowError("controller partial-rekey counter exhausted")

            controller_counter = last_controller_counter + 1
            encoded_device = self._encode_counter(received_device_counter)
            encoded_controller = self._encode_counter(controller_counter)

            journal_row = connection.execute(
                """
                SELECT last_counter, active_counter
                FROM rekey_transactions
                WHERE device_id = ? AND session_id = ?
                """,
                (device_id, session_id),
            ).fetchone()

            journal_last = (
                0 if journal_row is None
                else self._decode_counter(journal_row[0])
            )
            if journal_row is not None and journal_row[1] is not None:
                raise ValueError("a rekey transaction is already active")
            if controller_counter <= journal_last:
                raise ValueError("controller journal counter is stale")

            if device_row is None:
                connection.execute(
                    """
                    INSERT INTO persistent_counters
                        (device_id, counter_name, counter_value)
                    VALUES (?, ?, ?)
                    """,
                    (device_id, device_counter_name, encoded_device),
                )
            else:
                connection.execute(
                    """
                    UPDATE persistent_counters
                    SET counter_value = ?
                    WHERE device_id = ? AND counter_name = ?
                    """,
                    (encoded_device, device_id, device_counter_name),
                )

            if controller_row is None:
                connection.execute(
                    """
                    INSERT INTO persistent_counters
                        (device_id, counter_name, counter_value)
                    VALUES (?, ?, ?)
                    """,
                    (device_id, controller_counter_name, encoded_controller),
                )
            else:
                connection.execute(
                    """
                    UPDATE persistent_counters
                    SET counter_value = ?
                    WHERE device_id = ? AND counter_name = ?
                    """,
                    (encoded_controller, device_id, controller_counter_name),
                )

            if journal_row is None:
                connection.execute(
                    """
                    INSERT INTO rekey_transactions
                        (device_id, session_id, last_counter, active_counter,
                         nonce, phase, payload)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        device_id, session_id, encoded_controller,
                        encoded_controller, nonce, phase, payload,
                    ),
                )
            else:
                connection.execute(
                    """
                    UPDATE rekey_transactions
                    SET last_counter = ?, active_counter = ?, nonce = ?,
                        phase = ?, payload = ?
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (
                        encoded_controller, encoded_controller, nonce,
                        phase, payload, device_id, session_id,
                    ),
                )

        return controller_counter

    def update_rekey_transaction(
        self,
        device_id: str,
        session_id: str,
        *,
        expected_counter: int,
        expected_phase: str,
        new_phase: str,
        payload: bytes,
    ) -> None:
        self._validate_identity(device_id, session_id)
        self._validate_rekey_counter(expected_counter)

        if not isinstance(expected_phase, str) or not expected_phase:
            raise ValueError("expected_phase must be a non-empty string")
        if not isinstance(new_phase, str) or not new_phase:
            raise ValueError("new_phase must be a non-empty string")
        if not isinstance(payload, bytes) or not payload:
            raise ValueError("payload must be non-empty bytes")

        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT active_counter, phase
                FROM rekey_transactions
                WHERE device_id = ? AND session_id = ?
                """,
                (device_id, session_id),
            ).fetchone()

            if (
                row is None
                or row[0] is None
                or self._decode_counter(row[0]) != expected_counter
                or row[1] != expected_phase
            ):
                raise ValueError("rekey transaction state is stale")

            connection.execute(
                """
                UPDATE rekey_transactions
                SET phase = ?, payload = ?
                WHERE device_id = ? AND session_id = ?
                """,
                (new_phase, payload, device_id, session_id),
            )

    def commit_paired_rekey_checkpoints(
        self,
        device_namespace: str,
        receiver_namespace: str,
        controller_namespace: str,
        session_id: str,
        *,
        device_expected_version: int,
        receiver_expected_version: int,
        device_counter: int,
        controller_counter: int,
        device_nonce: bytes,
        device_payload: bytes,
        receiver_payload: bytes,
        expected_device_payload: bytes,
        expected_controller_payload: bytes,
        expected_recovery_epoch: Optional[int] = None,
    ):
        """Atomically persist paired checkpoints, journals and recovery epoch."""
        namespaces = (
            device_namespace,
            receiver_namespace,
            controller_namespace,
        )
        if len(set(namespaces)) != 3:
            raise ValueError("device, receiver and controller namespaces must differ")

        for namespace in namespaces:
            self._validate_identity(namespace, session_id)

        self._validate_version(device_expected_version)
        self._validate_version(receiver_expected_version)
        self._validate_payload(device_payload)
        self._validate_payload(receiver_payload)
        self._validate_payload(expected_device_payload)
        self._validate_payload(expected_controller_payload)
        self._validate_rekey_counter(device_counter)
        self._validate_rekey_counter(controller_counter)

        if device_counter == 0 or controller_counter == 0:
            raise ValueError("partial-rekey counters must be non-zero")
        if not isinstance(device_nonce, bytes) or len(device_nonce) != 12:
            raise ValueError("device_nonce must contain exactly 12 bytes")
        if expected_recovery_epoch is not None:
            self._validate_counter(expected_recovery_epoch)

        device_new_version = device_expected_version + 1
        receiver_new_version = receiver_expected_version + 1
        self._validate_version(device_new_version)
        self._validate_version(receiver_new_version)

        with self._transaction() as connection:
            checkpoint_rows = {}
            for namespace in (device_namespace, receiver_namespace):
                row = connection.execute(
                    """
                    SELECT version
                    FROM checkpoint_versions
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (namespace, session_id),
                ).fetchone()
                checkpoint_rows[namespace] = (
                    0 if row is None else int(row[0])
                )

            if checkpoint_rows[device_namespace] != device_expected_version:
                raise ValueError("device checkpoint version is stale")
            if checkpoint_rows[receiver_namespace] != receiver_expected_version:
                raise ValueError("receiver checkpoint version is stale")

            if expected_recovery_epoch is not None:
                recovery_row = connection.execute(
                    """
                    SELECT committed_epoch
                    FROM recovery_epochs
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (device_namespace, session_id),
                ).fetchone()

                if recovery_row is None:
                    raise ValueError("server recovery epoch is not initialized")

                durable_epoch = self._decode_counter(recovery_row[0])
                if durable_epoch != expected_recovery_epoch:
                    raise ValueError("server recovery epoch is stale")

            journal_rows = {}
            for namespace in (device_namespace, controller_namespace):
                row = connection.execute(
                    """
                    SELECT active_counter, nonce, phase, payload
                    FROM rekey_transactions
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (namespace, session_id),
                ).fetchone()
                if row is None:
                    raise ValueError("paired partial-rekey journal is missing")
                journal_rows[namespace] = row

            device_row = journal_rows[device_namespace]
            controller_row = journal_rows[controller_namespace]

            if (
                device_row[0] is None
                or self._decode_counter(device_row[0]) != device_counter
                or bytes(device_row[1]) != device_nonce
                or device_row[2] != "REQUEST_CREATED"
                or bytes(device_row[3]) != expected_device_payload
            ):
                raise ValueError("device partial-rekey journal mismatch")

            if (
                controller_row[0] is None
                or self._decode_counter(controller_row[0]) != controller_counter
                or bytes(controller_row[1]) != device_nonce
                or controller_row[2] != "RESPONSE_ISSUED"
                or bytes(controller_row[3]) != expected_controller_payload
            ):
                raise ValueError("controller partial-rekey journal mismatch")

            for namespace, new_version, payload in (
                (device_namespace, device_new_version, device_payload),
                (receiver_namespace, receiver_new_version, receiver_payload),
            ):
                if checkpoint_rows[namespace] == 0:
                    connection.execute(
                        """
                        INSERT INTO checkpoint_versions
                            (device_id, session_id, version, payload)
                        VALUES (?, ?, ?, ?)
                        """,
                        (namespace, session_id, new_version, payload),
                    )
                else:
                    connection.execute(
                        """
                        UPDATE checkpoint_versions
                        SET version = ?, payload = ?
                        WHERE device_id = ? AND session_id = ?
                        """,
                        (new_version, payload, namespace, session_id),
                    )

            # Reset the server epoch in the same transaction as both
            # endpoint checkpoints and the paired journal finalization.
            if expected_recovery_epoch is not None:
                connection.execute(
                    """
                    UPDATE recovery_epochs
                    SET committed_epoch = ?
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (
                        self._encode_counter(0),
                        device_namespace,
                        session_id,
                    ),
                )

            # Persist the energy event atomically with the paired
            # cryptographic checkpoint and journal commit.
            connection.execute(
                """
                INSERT INTO partial_rekey_energy_events (
                    device_id, session_id,
                    device_counter, controller_counter, consumed
                )
                VALUES (?, ?, ?, ?, 0)
                """,
                (
                    device_namespace,
                    session_id,
                    self._encode_counter(device_counter),
                    self._encode_counter(controller_counter),
                ),
            )

            # Clear active transaction state, retaining both high-water marks.
            for namespace in (device_namespace, controller_namespace):
                connection.execute(
                    """
                    UPDATE rekey_transactions
                    SET active_counter = NULL,
                        nonce = NULL,
                        phase = NULL,
                        payload = NULL
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (namespace, session_id),
                )

        return device_new_version, receiver_new_version

    def get_pending_partial_rekey_energy_events(
        self, device_id, session_id
    ):
        """Return pending partial-rekey transaction identifiers."""
        self._validate_identity(device_id, session_id)
        with self._lock:
            connection = self._connect()
            try:
                rows = connection.execute(
                    """
                    SELECT device_counter, controller_counter
                    FROM partial_rekey_energy_events
                    WHERE device_id = ? AND session_id = ? AND consumed = 0
                    ORDER BY device_counter, controller_counter
                    """,
                    (device_id, session_id),
                ).fetchall()
            finally:
                connection.close()

        return tuple(
            (
                self._decode_counter(row[0]),
                self._decode_counter(row[1]),
            )
            for row in rows
        )

    def consume_partial_rekey_energy_events(
        self, device_id, session_id, events
    ):
        """Mark exactly the energy events charged by a completed step."""
        self._validate_identity(device_id, session_id)
        events = tuple(events)
        if not events:
            return

        with self._transaction() as connection:
            for device_counter, controller_counter in events:
                self._validate_rekey_counter(device_counter)
                self._validate_rekey_counter(controller_counter)
                cursor = connection.execute(
                    """
                    UPDATE partial_rekey_energy_events
                    SET consumed = 1
                    WHERE device_id = ? AND session_id = ?
                      AND device_counter = ? AND controller_counter = ?
                      AND consumed = 0
                    """,
                    (
                        device_id,
                        session_id,
                        self._encode_counter(device_counter),
                        self._encode_counter(controller_counter),
                    ),
                )
                if cursor.rowcount != 1:
                    raise ValueError(
                        "partial-rekey energy event is missing or already consumed"
                    )

    def finalize_paired_rekey_transactions(
        self,
        device_namespace: str,
        controller_namespace: str,
        session_id: str,
        *,
        device_counter: int,
        controller_counter: int,
        device_nonce: bytes,
        expected_device_payload: bytes,
        expected_controller_payload: bytes,
    ) -> None:
        """Atomically finalize matching device and controller rekey journals.

        Both complete journal payloads must match the authenticated
        transaction. Persistent counter high-water marks are retained.
        """
        self._validate_identity(device_namespace, session_id)
        self._validate_identity(controller_namespace, session_id)
        self._validate_rekey_counter(device_counter)
        self._validate_rekey_counter(controller_counter)

        if device_counter == 0 or controller_counter == 0:
            raise ValueError("partial-rekey counters must be non-zero")
        if not isinstance(device_nonce, bytes) or len(device_nonce) != 12:
            raise ValueError("device_nonce must contain exactly 12 bytes")
        self._validate_payload(expected_device_payload)
        self._validate_payload(expected_controller_payload)

        with self._transaction() as connection:
            rows = {}
            for namespace in (device_namespace, controller_namespace):
                row = connection.execute(
                    """
                    SELECT active_counter, nonce, phase, payload
                    FROM rekey_transactions
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (namespace, session_id),
                ).fetchone()
                if row is None:
                    raise ValueError(
                        "paired partial-rekey journal is missing"
                    )
                rows[namespace] = row

            device_row = rows[device_namespace]
            controller_row = rows[controller_namespace]

            if (
                device_row[0] is None
                or self._decode_counter(device_row[0]) != device_counter
                or bytes(device_row[1]) != device_nonce
                or device_row[2] != "REQUEST_CREATED"
                or bytes(device_row[3]) != expected_device_payload
            ):
                raise ValueError(
                    "device partial-rekey journal does not match transaction"
                )

            if (
                controller_row[0] is None
                or self._decode_counter(controller_row[0]) != controller_counter
                or bytes(controller_row[1]) != device_nonce
                or controller_row[2] != "RESPONSE_ISSUED"
                or bytes(controller_row[3]) != expected_controller_payload
            ):
                raise ValueError(
                    "controller partial-rekey journal does not match transaction"
                )

            for namespace in (device_namespace, controller_namespace):
                connection.execute(
                    """
                    UPDATE rekey_transactions
                    SET active_counter = NULL,
                        nonce = NULL,
                        phase = NULL,
                        payload = NULL
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (namespace, session_id),
                )

    def clear_rekey_transaction(
        self,
        device_id: str,
        session_id: str,
        *,
        expected_counter: int,
        expected_phase: str,
    ) -> None:
        self._validate_identity(device_id, session_id)
        self._validate_rekey_counter(expected_counter)

        if not isinstance(expected_phase, str) or not expected_phase:
            raise ValueError("expected_phase must be a non-empty string")

        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT active_counter, phase
                FROM rekey_transactions
                WHERE device_id = ? AND session_id = ?
                """,
                (device_id, session_id),
            ).fetchone()

            if (
                row is None
                or row[0] is None
                or self._decode_counter(row[0]) != expected_counter
                or row[1] != expected_phase
            ):
                raise ValueError("rekey transaction state is stale")

            connection.execute(
                """
                UPDATE rekey_transactions
                SET active_counter = NULL, nonce = NULL,
                    phase = NULL, payload = NULL
                WHERE device_id = ? AND session_id = ?
                """,
                (device_id, session_id),
            )

    # ------------------------------------------------------------------
    # IV-A: Atomic controller-side replay protection
    # ------------------------------------------------------------------

    def accept_counter_and_save_checkpoint(
        self,
        counter_namespace: str,
        counter_name: str,
        received_value: int,
        checkpoint_namespace: str,
        session_id: str,
        *,
        expected_version: int,
        new_version: int,
        payload: bytes,
        recovery_epoch_device_id: Optional[str] = None,
        expected_recovery_epoch: Optional[int] = None,
        new_recovery_epoch: Optional[int] = None,
    ) -> int:
        """Atomically accept counter, checkpoint and recovery epoch."""
        if not isinstance(counter_namespace, str) or not counter_namespace:
            raise ValueError("counter_namespace must be non-empty")

        self._validate_counter_name(counter_name)
        self._validate_identity(checkpoint_namespace, session_id)
        self._validate_version(expected_version)
        self._validate_version(new_version)
        self._validate_payload(payload)

        if (
            not isinstance(received_value, int)
            or isinstance(received_value, bool)
            or not 1 <= received_value <= _MAX_UINT64
        ):
            raise ValueError("received_value must be a non-zero uint64")

        if new_version != expected_version + 1:
            raise ValueError("new_version must equal expected_version + 1")

        epoch_arguments = (
            recovery_epoch_device_id,
            expected_recovery_epoch,
            new_recovery_epoch,
        )
        if any(value is not None for value in epoch_arguments):
            if any(value is None for value in epoch_arguments):
                raise ValueError("all recovery epoch arguments are required")
            self._validate_identity(recovery_epoch_device_id, session_id)
            self._validate_counter(expected_recovery_epoch)
            self._validate_counter(new_recovery_epoch)
            if new_recovery_epoch <= expected_recovery_epoch:
                raise ValueError("new recovery epoch must advance")

        encoded_counter = self._encode_counter(received_value)

        with self._transaction() as connection:
            counter_row = connection.execute(
                """
                SELECT counter_value
                FROM persistent_counters
                WHERE device_id = ? AND counter_name = ?
                """,
                (counter_namespace, counter_name),
            ).fetchone()

            current_counter = (
                0 if counter_row is None
                else self._decode_counter(counter_row[0])
            )

            if received_value <= current_counter:
                raise ValueError(
                    "replayed or stale persistent counter: "
                    "received={}, accepted={}".format(
                        received_value, current_counter
                    )
                )

            checkpoint_row = connection.execute(
                """
                SELECT version
                FROM checkpoint_versions
                WHERE device_id = ? AND session_id = ?
                """,
                (checkpoint_namespace, session_id),
            ).fetchone()

            current_version = (
                0 if checkpoint_row is None
                else int(checkpoint_row[0])
            )

            if current_version != expected_version:
                raise ValueError(
                    "receiver checkpoint version is stale or out of sequence"
                )

            if recovery_epoch_device_id is not None:
                recovery_row = connection.execute(
                    """
                    SELECT committed_epoch
                    FROM recovery_epochs
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (recovery_epoch_device_id, session_id),
                ).fetchone()

                if recovery_row is None:
                    raise ValueError("server recovery epoch is not initialized")

                durable_epoch = self._decode_counter(recovery_row[0])
                if durable_epoch != expected_recovery_epoch:
                    raise ValueError("server recovery epoch is stale")

            if counter_row is None:
                connection.execute(
                    """
                    INSERT INTO persistent_counters
                        (device_id, counter_name, counter_value)
                    VALUES (?, ?, ?)
                    """,
                    (counter_namespace, counter_name, encoded_counter),
                )
            else:
                connection.execute(
                    """
                    UPDATE persistent_counters
                    SET counter_value = ?
                    WHERE device_id = ? AND counter_name = ?
                    """,
                    (encoded_counter, counter_namespace, counter_name),
                )

            if checkpoint_row is None:
                connection.execute(
                    """
                    INSERT INTO checkpoint_versions
                        (device_id, session_id, version, payload)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        checkpoint_namespace,
                        session_id,
                        new_version,
                        payload,
                    ),
                )
            else:
                connection.execute(
                    """
                    UPDATE checkpoint_versions
                    SET version = ?, payload = ?
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (
                        new_version,
                        payload,
                        checkpoint_namespace,
                        session_id,
                    ),
                )

            if recovery_epoch_device_id is not None:
                connection.execute(
                    """
                    UPDATE recovery_epochs
                    SET committed_epoch = ?
                    WHERE device_id = ? AND session_id = ?
                    """,
                    (
                        self._encode_counter(new_recovery_epoch),
                        recovery_epoch_device_id,
                        session_id,
                    ),
                )

        return new_version

    def accept_monotonic_counter(
        self,
        device_id: str,
        counter_name: str,
        received_value: int,
    ) -> None:
        """Atomically accept a strictly increasing authenticated counter.

        Unlike advance_persistent_counter(), this permits gaps because
        earlier authenticated messages may have been lost. Duplicate,
        stale, and out-of-order values are rejected.
        """
        if not isinstance(device_id, str) or not device_id:
            raise ValueError("device_id must be non-empty")

        self._validate_counter_name(counter_name)

        if (
            not isinstance(received_value, int)
            or isinstance(received_value, bool)
            or not 1 <= received_value <= _MAX_UINT64
        ):
            raise ValueError("received_value must be a non-zero uint64")

        encoded = self._encode_counter(received_value)

        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT counter_value
                FROM persistent_counters
                WHERE device_id = ? AND counter_name = ?
                """,
                (device_id, counter_name),
            ).fetchone()

            current = 0 if row is None else self._decode_counter(row[0])

            if received_value <= current:
                raise ValueError(
                    "replayed or stale persistent counter: "
                    "received={}, accepted={}".format(
                        received_value, current
                    )
                )

            if row is None:
                connection.execute(
                    """
                    INSERT INTO persistent_counters
                        (device_id, counter_name, counter_value)
                    VALUES (?, ?, ?)
                    """,
                    (device_id, counter_name, encoded),
                )
            else:
                connection.execute(
                    """
                    UPDATE persistent_counters
                    SET counter_value = ?
                    WHERE device_id = ? AND counter_name = ?
                    """,
                    (encoded, device_id, counter_name),
                )
