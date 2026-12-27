"""Centralized energy-aware runtime adaptation.

Implements the deterministic controller mapping specified
in manuscript Section IV-G(a).

Cryptographic primitives and authenticated recovery remain
outside this policy module.
"""

import math
from dataclasses import dataclass


ENERGY_HIGH = 0.70
ENERGY_LOW = 0.30

TRAFFIC_THRESHOLD_PPS = 2.0

MIN_KEY_UPDATE_INTERVAL_S = 10
MID_KEY_UPDATE_INTERVAL_S = 20
MAX_KEY_UPDATE_INTERVAL_S = 40

VALID_SYNC_STATES = frozenset({
    "SYNCED",
    "DEGRADED",
    "UNSYNC",
})


@dataclass(frozen=True)
class RuntimeConfig:
    """Authenticated runtime configuration parameters."""

    mode: str
    whitening_probability: float
    key_update_interval_s: int
    tx_limit_pps: int
    recovery_depth: int


@dataclass(frozen=True)
class ControllerDecision:
    """One runtime policy decision for an authoritative interval."""

    interval_id: int
    config: RuntimeConfig
    energy: float
    offered_traffic_pps: float
    synchronization: str
    observation_received_monotonic: float
    decision_monotonic: float


def choose_config(
    energy: float,
    traffic: float,
    sync: str,
) -> RuntimeConfig:
    """Map measured runtime state to a bounded configuration."""

    if (
        isinstance(energy, bool)
        or not isinstance(energy, (int, float))
        or not math.isfinite(energy)
        or not 0.0 <= energy <= 1.0
    ):
        raise ValueError(
            "Energy must be finite and normalized to [0,1]"
        )

    if (
        isinstance(traffic, bool)
        or not isinstance(traffic, (int, float))
        or not math.isfinite(traffic)
        or traffic < 0.0
    ):
        raise ValueError(
            "Offered traffic must be finite and nonnegative"
        )

    if (
        not isinstance(sync, str)
        or sync not in VALID_SYNC_STATES
    ):
        raise ValueError("Invalid synchronization state")

    # IV-G(a): energy-dependent mode selection.
    if energy > ENERGY_HIGH:
        mode = "HIGH"
        probability = 1.0
        tx_limit = 5
        recovery_depth = 10

    elif energy > ENERGY_LOW:
        mode = "MEDIUM"
        probability = 0.5
        tx_limit = 2
        recovery_depth = 6

    else:
        mode = "LOW"
        probability = 0.0
        tx_limit = 1
        recovery_depth = 3

    # IV-G(a): traffic-dependent base key-update interval.
    if mode == "HIGH":
        if traffic > TRAFFIC_THRESHOLD_PPS:
            base_interval = MIN_KEY_UPDATE_INTERVAL_S
        else:
            base_interval = MID_KEY_UPDATE_INTERVAL_S

    elif mode == "MEDIUM":
        base_interval = MID_KEY_UPDATE_INTERVAL_S

    else:
        base_interval = MAX_KEY_UPDATE_INTERVAL_S

    # IV-G(a): synchronization-dependent adjustment.
    if sync == "SYNCED":
        key_interval = base_interval

    elif sync == "DEGRADED":
        key_interval = min(
            base_interval,
            MID_KEY_UPDATE_INTERVAL_S,
        )

    else:
        key_interval = MIN_KEY_UPDATE_INTERVAL_S

    # Enforce the methodological interval bounds.
    if not (
        MIN_KEY_UPDATE_INTERVAL_S
        <= key_interval
        <= MAX_KEY_UPDATE_INTERVAL_S
    ):
        raise RuntimeError(
            "Controller produced an invalid key-update interval"
        )

    return RuntimeConfig(
        mode=mode,
        whitening_probability=probability,
        key_update_interval_s=key_interval,
        tx_limit_pps=tx_limit,
        recovery_depth=recovery_depth,
    )


def effective_transmission_rate(
    offered_traffic_pps: float,
    config: RuntimeConfig,
) -> float:
    """Return min(offered traffic, configured transmission limit)."""

    if (
        isinstance(offered_traffic_pps, bool)
        or not isinstance(offered_traffic_pps, (int, float))
        or not math.isfinite(offered_traffic_pps)
        or offered_traffic_pps < 0.0
    ):
        raise ValueError("Invalid offered traffic rate")

    if not isinstance(config, RuntimeConfig):
        raise TypeError("Invalid runtime configuration")

    return min(
        float(offered_traffic_pps),
        float(config.tx_limit_pps),
    )


MAX_CONTROLLER_INTERVAL_ID = 9007199254740991


def select_interval_config(
    *,
    interval_id: int,
    energy: float,
    traffic: float,
    sync: str,
    observation_received_monotonic: float,
    now_monotonic: float,
    maximum_observation_age_s: float,
    previous=None,
):
    """Select or reuse one runtime configuration per interval.

    The caller must supply an authenticated observation and
    the server-authoritative controller interval identifier.

    Returns:
        (ControllerDecision, bool)

    The Boolean is True only when a new decision is created.
    """

    if (
        type(interval_id) is not int
        or not 1 <= interval_id <= MAX_CONTROLLER_INTERVAL_ID
    ):
        raise ValueError("Invalid controller interval identifier")

    for value in (
        observation_received_monotonic,
        now_monotonic,
        maximum_observation_age_s,
    ):
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or value < 0.0
        ):
            raise ValueError("Invalid controller timing value")

    if maximum_observation_age_s <= 0.0:
        raise ValueError("Invalid observation freshness bound")

    observation_age = (
        now_monotonic - observation_received_monotonic
    )

    if (
        observation_age < 0.0
        or observation_age > maximum_observation_age_s
    ):
        raise ValueError(
            "Runtime observation is stale or temporally invalid"
        )

    if previous is not None:

        if not isinstance(previous, ControllerDecision):
            raise TypeError("Invalid cached controller decision")

        if interval_id < previous.interval_id:
            raise ValueError(
                "Backward controller interval transition rejected"
            )

        if interval_id == previous.interval_id:
            return previous, False

    config = choose_config(
        energy,
        traffic,
        sync,
    )

    decision = ControllerDecision(
        interval_id=interval_id,
        config=config,
        energy=float(energy),
        offered_traffic_pps=float(traffic),
        synchronization=sync,
        observation_received_monotonic=float(
            observation_received_monotonic
        ),
        decision_monotonic=float(now_monotonic),
    )

    return decision, True
