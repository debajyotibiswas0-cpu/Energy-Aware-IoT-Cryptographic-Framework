"""Dedicated validation of the active IV-F partial-rekey protocol."""

from dataclasses import replace

import pytest

from energy_aware_iot_crypto.crypto.partial_rekey import (
    PartialRekeyAuthenticationError,
    PartialRekeyResult,
    derive_partial_rekey_keys,
    create_partial_rekey_request,
    authenticate_partial_rekey_request,
    accept_partial_rekey_request,
    complete_partial_rekey,
)

from energy_aware_iot_crypto.crypto.key_derivation import (
    hkdf_sha256,
)


MASTER_KEY = b"M" * 32
SESSION_BINDING = b"T" * 32

DEVICE_ID = "DEVICE_01"
SESSION_ID = "SESSION_01"

DEVICE_COUNTER = 1
CONTROLLER_COUNTER = 1


def flip_byte(value):
    return bytes([value[0] ^ 1]) + value[1:]


def make_request(**overrides):
    parameters = {
        "master_rekey_key": MASTER_KEY,
        "session_binding": SESSION_BINDING,
        "device_id": DEVICE_ID,
        "session_id": SESSION_ID,
        "device_counter": DEVICE_COUNTER,
    }

    parameters.update(overrides)

    return create_partial_rekey_request(**parameters)


def authenticate(request, **overrides):
    parameters = {
        "request": request,
        "master_rekey_key": MASTER_KEY,
        "session_binding": SESSION_BINDING,
        "expected_device_id": DEVICE_ID,
        "expected_session_id": SESSION_ID,
    }

    parameters.update(overrides)

    return authenticate_partial_rekey_request(**parameters)


def make_response(request, **overrides):
    parameters = {
        "request": request,
        "master_rekey_key": MASTER_KEY,
        "session_binding": SESSION_BINDING,
        "expected_device_id": DEVICE_ID,
        "expected_session_id": SESSION_ID,
        "controller_counter": CONTROLLER_COUNTER,
    }

    parameters.update(overrides)

    return accept_partial_rekey_request(**parameters)


def complete(request, response, **overrides):
    parameters = {
        "request": request,
        "response": response,
        "master_rekey_key": MASTER_KEY,
        "session_binding": SESSION_BINDING,
    }

    parameters.update(overrides)

    return complete_partial_rekey(**parameters)


@pytest.fixture
def exchange():
    request = make_request()
    authenticate(request)
    response = make_response(request)

    return request, response


# ============================================================
# IV-F: Dedicated partial-rekey key derivation.
# ============================================================


def test_partial_rekey_keys_are_independent():
    keys = derive_partial_rekey_keys(MASTER_KEY)

    assert set(keys) == {"mac", "aead"}

    assert len(keys["mac"]) == 32
    assert len(keys["aead"]) == 32

    assert keys["mac"] != keys["aead"]
    assert keys["mac"] != MASTER_KEY
    assert keys["aead"] != MASTER_KEY

    assert keys == derive_partial_rekey_keys(MASTER_KEY)


def test_partial_rekey_keys_change_with_master_key():
    first = derive_partial_rekey_keys(MASTER_KEY)
    second = derive_partial_rekey_keys(b"N" * 32)

    assert first["mac"] != second["mac"]
    assert first["aead"] != second["aead"]


@pytest.mark.parametrize(
    "invalid_key",
    [
        b"",
        b"K" * 31,
        b"K" * 33,
    ],
)
def test_partial_rekey_rejects_invalid_master_key(invalid_key):
    with pytest.raises(ValueError):
        derive_partial_rekey_keys(invalid_key)


# ============================================================
# IV-F: Authenticated two-message exchange.
# ============================================================


def test_authenticated_two_message_exchange(exchange):
    request, response = exchange

    result = complete(request, response)

    assert isinstance(result, PartialRekeyResult)

    assert request.device_id == DEVICE_ID
    assert request.session_id == SESSION_ID

    assert response.device_id == DEVICE_ID
    assert response.session_id == SESSION_ID

    assert result.device_counter == DEVICE_COUNTER
    assert result.controller_counter == CONTROLLER_COUNTER

    assert result.device_nonce == request.nonce
    assert result.controller_nonce == response.controller_nonce

    assert response.device_nonce == request.nonce

    assert len(result.device_nonce) == 12
    assert len(result.controller_nonce) == 12
    assert len(result.new_seed) == 32

    assert result.device_nonce != result.controller_nonce
    assert result.new_seed != MASTER_KEY


def test_exact_transaction_reconstruction_is_deterministic(exchange):
    request, response = exchange

    assert make_request() == request
    assert make_response(request) == response

    assert complete(request, response) == complete(
        request,
        response,
    )


def test_new_seed_matches_explicit_hkdf_context(exchange):
    request, response = exchange

    def field(value):
        return len(value).to_bytes(4, "big") + value

    context = (
        field(request.nonce)
        + field(response.controller_nonce)
        + request.device_counter.to_bytes(8, "big")
        + response.controller_counter.to_bytes(8, "big")
        + field(SESSION_BINDING)
        + b"PARTIAL-REKEY"
    )

    expected = hkdf_sha256(
        MASTER_KEY,
        salt=SESSION_BINDING,
        info=(
            b"EA-IOT-v1/IV-F/PARTIAL-REKEY/NEW-SEED"
            + context
        ),
        length=32,
    )

    assert complete(request, response).new_seed == expected


# ============================================================
# IV-F: Request authentication and context binding.
# ============================================================


@pytest.mark.parametrize(
    "field_name",
    [
        "device_id",
        "session_id",
        "device_counter",
        "nonce",
        "ciphertext",
    ],
)
def test_modified_request_is_rejected(exchange, field_name):
    request, _ = exchange

    value = getattr(request, field_name)

    if isinstance(value, bytes):
        changed = flip_byte(value)
    elif isinstance(value, int):
        changed = value + 1
    else:
        changed = value + "-modified"

    modified = replace(
        request,
        **{field_name: changed}
    )

    with pytest.raises(PartialRekeyAuthenticationError):
        authenticate(modified)

    with pytest.raises(PartialRekeyAuthenticationError):
        make_response(modified)

    # Original authenticated request remains valid.
    authenticate(request)


@pytest.mark.parametrize(
    "overrides",
    [
        {"master_rekey_key": b"N" * 32},
        {"session_binding": b"U" * 32},
        {"expected_device_id": "DEVICE_02"},
        {"expected_session_id": "SESSION_02"},
    ],
)
def test_request_rejects_incorrect_context(exchange, overrides):
    request, _ = exchange

    with pytest.raises(PartialRekeyAuthenticationError):
        authenticate(request, **overrides)

    with pytest.raises(PartialRekeyAuthenticationError):
        make_response(request, **overrides)


# ============================================================
# IV-F: Response authentication and transaction binding.
# ============================================================


@pytest.mark.parametrize(
    "field_name",
    [
        "device_id",
        "session_id",
        "device_counter",
        "controller_counter",
        "device_nonce",
        "controller_nonce",
        "ciphertext",
    ],
)
def test_modified_response_is_rejected(exchange, field_name):
    request, response = exchange

    value = getattr(response, field_name)

    if isinstance(value, bytes):
        changed = flip_byte(value)
    elif isinstance(value, int):
        changed = value + 1
    else:
        changed = value + "-modified"

    modified = replace(
        response,
        **{field_name: changed}
    )

    with pytest.raises(PartialRekeyAuthenticationError):
        complete(request, modified)

    assert len(complete(request, response).new_seed) == 32


@pytest.mark.parametrize(
    "overrides",
    [
        {"master_rekey_key": b"N" * 32},
        {"session_binding": b"U" * 32},
    ],
)
def test_response_rejects_incorrect_context(exchange, overrides):
    request, response = exchange

    with pytest.raises(PartialRekeyAuthenticationError):
        complete(request, response, **overrides)


def test_response_cannot_be_reused_for_another_request(exchange):
    _, response = exchange

    second_request = make_request(
        device_counter=DEVICE_COUNTER + 1,
    )

    authenticate(second_request)

    with pytest.raises(PartialRekeyAuthenticationError):
        complete(second_request, response)


# ============================================================
# IV-F: Counter-dependent nonce and seed diversification.
# ============================================================


def test_device_counter_changes_nonce_and_new_seed(exchange):
    request, response = exchange

    second_request = make_request(
        device_counter=DEVICE_COUNTER + 1,
    )

    authenticate(second_request)

    second_response = make_response(
        second_request,
        controller_counter=CONTROLLER_COUNTER + 1,
    )

    first_result = complete(request, response)
    second_result = complete(
        second_request,
        second_response,
    )

    assert first_result.device_nonce != second_result.device_nonce

    assert (
        first_result.controller_nonce
        != second_result.controller_nonce
    )

    assert first_result.new_seed != second_result.new_seed


def test_controller_counter_changes_nonce_and_new_seed(exchange):
    request, response = exchange

    second_response = make_response(
        request,
        controller_counter=CONTROLLER_COUNTER + 1,
    )

    first_result = complete(request, response)
    second_result = complete(request, second_response)

    assert first_result.device_nonce == second_result.device_nonce

    assert (
        first_result.controller_nonce
        != second_result.controller_nonce
    )

    assert first_result.new_seed != second_result.new_seed


def test_session_binding_changes_partial_rekey_material(exchange):
    request, response = exchange

    binding = b"U" * 32

    second_request = make_request(
        session_binding=binding,
    )

    authenticate(
        second_request,
        session_binding=binding,
    )

    second_response = make_response(
        second_request,
        session_binding=binding,
    )

    first_result = complete(request, response)

    second_result = complete(
        second_request,
        second_response,
        session_binding=binding,
    )

    assert first_result.device_nonce != second_result.device_nonce

    assert (
        first_result.controller_nonce
        != second_result.controller_nonce
    )

    assert first_result.new_seed != second_result.new_seed


# ============================================================
# IV-F: Counter validity and uint64 boundaries.
# ============================================================


@pytest.mark.parametrize(
    "invalid_counter",
    [
        0,
        -1,
        True,
        1 << 64,
    ],
)
def test_invalid_device_counter_is_rejected(invalid_counter):
    with pytest.raises(ValueError):
        make_request(
            device_counter=invalid_counter,
        )


@pytest.mark.parametrize(
    "invalid_counter",
    [
        0,
        -1,
        True,
        1 << 64,
    ],
)
def test_invalid_controller_counter_is_rejected(
    exchange,
    invalid_counter,
):
    request, _ = exchange

    with pytest.raises(ValueError):
        make_response(
            request,
            controller_counter=invalid_counter,
        )


def test_maximum_uint64_counters_are_supported():
    maximum = (1 << 64) - 1

    request = make_request(
        device_counter=maximum,
    )

    authenticate(request)

    response = make_response(
        request,
        controller_counter=maximum,
    )

    result = complete(request, response)

    assert result.device_counter == maximum
    assert result.controller_counter == maximum
    assert len(result.new_seed) == 32
