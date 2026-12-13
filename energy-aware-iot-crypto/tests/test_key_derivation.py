import pytest

from energy_aware_iot_crypto.crypto.key_derivation import (
    derive_operational_keys,
)


@pytest.fixture
def derivation_args():
    return {
        "device_id": "iot-device-01",
        "session_id": "iot-session-01",
        "epoch": 1,
        "transcript_hash": b"T" * 32,
    }


def test_ack_key_is_derived_and_has_correct_length(derivation_args):
    keys = derive_operational_keys(b"K" * 32, **derivation_args)

    assert "ack_aead_key" in keys
    assert len(keys["ack_aead_key"]) == 32


def test_ack_key_is_separate_from_application_aead_key(derivation_args):
    keys = derive_operational_keys(b"K" * 32, **derivation_args)

    assert keys["ack_aead_key"] != keys["aead_key"]


def test_operational_key_derivation_is_deterministic(derivation_args):
    first = derive_operational_keys(b"K" * 32, **derivation_args)
    second = derive_operational_keys(b"K" * 32, **derivation_args)

    assert first == second


@pytest.mark.parametrize(
    "changed_context",
    [
        {"device_id": "iot-device-02"},
        {"session_id": "iot-session-02"},
        {"epoch": 2},
        {"transcript_hash": b"U" * 32},
    ],
)
def test_ack_key_changes_with_context(derivation_args, changed_context):
    original = derive_operational_keys(b"K" * 32, **derivation_args)

    modified_args = dict(derivation_args)
    modified_args.update(changed_context)

    modified = derive_operational_keys(b"K" * 32, **modified_args)

    assert original["ack_aead_key"] != modified["ack_aead_key"]


from energy_aware_iot_crypto.crypto.key_derivation import (
    derive_rekey_material,
)


@pytest.fixture
def rekey_args():
    return {
        "transaction_nonce": b"N" * 12,
        "rekey_counter": 1,
        "device_id": "iot-device-01",
        "session_id": "iot-session-01",
        "transcript_hash": b"T" * 32,
    }


def test_rekey_material_is_deterministic(rekey_args):
    first = derive_rekey_material(b"K" * 32, **rekey_args)
    second = derive_rekey_material(b"K" * 32, **rekey_args)
    assert first == second


def test_rekey_material_outputs_are_independent(rekey_args):
    keys = derive_rekey_material(b"K" * 32, **rekey_args)
    assert set(keys) == {
        "new_shared_secret",
        "new_authentication_key",
        "confirmation_key",
    }
    assert all(len(value) == 32 for value in keys.values())
    assert len(set(keys.values())) == 3


@pytest.mark.parametrize(
    "changed_context",
    [
        {"transaction_nonce": b"M" * 12},
        {"rekey_counter": 2},
        {"device_id": "iot-device-02"},
        {"session_id": "iot-session-02"},
        {"transcript_hash": b"U" * 32},
    ],
)
def test_rekey_material_changes_with_transaction_context(
    rekey_args, changed_context
):
    original = derive_rekey_material(b"K" * 32, **rekey_args)
    modified_args = dict(rekey_args)
    modified_args.update(changed_context)
    modified = derive_rekey_material(b"K" * 32, **modified_args)
    assert original != modified


def test_rekey_material_changes_with_old_root(rekey_args):
    first = derive_rekey_material(b"K" * 32, **rekey_args)
    second = derive_rekey_material(b"Z" * 32, **rekey_args)
    assert first != second


@pytest.mark.parametrize(
    "changed_input",
    [
        {"transaction_nonce": b"N" * 11},
        {"transaction_nonce": b"N" * 13},
        {"rekey_counter": -1},
        {"rekey_counter": 1 << 64},
        {"rekey_counter": True},
        {"device_id": ""},
        {"session_id": ""},
        {"transcript_hash": b"T" * 31},
    ],
)
def test_rekey_material_rejects_invalid_inputs(rekey_args, changed_input):
    arguments = dict(rekey_args)
    arguments.update(changed_input)
    with pytest.raises((TypeError, ValueError)):
        derive_rekey_material(b"K" * 32, **arguments)


def test_rekey_material_rejects_short_old_root(rekey_args):
    with pytest.raises(ValueError):
        derive_rekey_material(b"K" * 15, **rekey_args)
