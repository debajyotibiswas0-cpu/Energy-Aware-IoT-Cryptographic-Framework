import dataclasses

import pytest

from energy_aware_iot_crypto.device.rekey_client import (
    RekeyClient,
    RekeyRequest,
    RekeyResponse,
    RekeyConfirm,
    RekeyConfirmAck,
)
from energy_aware_iot_crypto.control_server.rekey_manager import (
    ServerRekeyManager,
    ServerRekeyRequest,
    ServerRekeyConfirm,
)


DEVICE_ID = "iot-device-01"
SESSION_ID = "iot-session-01"
OLD_ROOT = b"R" * 32
OLD_AUTH_KEY = b"A" * 32
TRANSCRIPT_HASH = b"T" * 32
NONCE = b"N" * 12
EPOCH = 7


@pytest.fixture
def endpoints():
    client = RekeyClient(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        bootstrap_seed=OLD_ROOT,
        authentication_key=OLD_AUTH_KEY,
        transcript_hash=TRANSCRIPT_HASH,
    )

    server = ServerRekeyManager()
    server.register_device(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        authentication_key=OLD_AUTH_KEY,
        bootstrap_seed=OLD_ROOT,
        transcript_hash=TRANSCRIPT_HASH,
    )
    return client, server


def prepare(client, server):
    request = client.create_request(epoch=EPOCH, nonce=NONCE)

    server_request = ServerRekeyRequest(
        device_id=request.device_id,
        session_id=request.session_id,
        epoch=request.epoch,
        counter=request.request_counter,
        nonce=request.nonce,
        transcript_hash=request.transcript_hash,
        authenticator=request.authenticator,
    )
    server_response = server.process_request(server_request)

    response = RekeyResponse(
        device_id=server_response.device_id,
        session_id=server_response.session_id,
        epoch=server_response.epoch,
        request_counter=server_response.counter,
        nonce=server_response.nonce,
        transcript_hash=server_response.transcript_hash,
        response_digest=server_response.response_digest,
        authenticator=server_response.authenticator,
    )
    client.accept_response(response)
    return request, server_request, response


def confirm(client, server, accept_ack=True):
    client_confirm = client.create_confirm()

    server_confirm = ServerRekeyConfirm(
        device_id=client_confirm.device_id,
        session_id=client_confirm.session_id,
        epoch=client_confirm.epoch,
        counter=client_confirm.request_counter,
        nonce=client_confirm.nonce,
        response_digest=client_confirm.response_digest,
        authenticator=client_confirm.authenticator,
    )
    server_ack = server.process_confirm(server_confirm)

    client_ack = RekeyConfirmAck(
        device_id=server_ack.device_id,
        session_id=server_ack.session_id,
        epoch=server_ack.epoch,
        request_counter=server_ack.counter,
        nonce=server_ack.nonce,
        response_digest=server_ack.response_digest,
        authenticator=server_ack.authenticator,
    )
    if accept_ack:
        client.accept_confirm_ack(client_ack)

    return client_confirm, server_confirm, client_ack


def test_authenticated_root_rekey_completes(endpoints):
    client, server = endpoints

    prepare(client, server)
    old_server_root = server.current_root(DEVICE_ID)

    assert old_server_root == OLD_ROOT
    assert client.bootstrap_seed == OLD_ROOT
    assert client.pending_shared_secret is not None

    confirm(client, server)

    assert client.bootstrap_seed == server.current_root(DEVICE_ID)
    assert client.bootstrap_seed != OLD_ROOT
    assert client.authentication_key == server.current_authentication_key(
        DEVICE_ID
    )
    assert client.pending_request is None
    assert server.last_counter(DEVICE_ID) == 1


def test_server_does_not_commit_before_confirm(endpoints):
    client, server = endpoints

    prepare(client, server)

    assert server.current_root(DEVICE_ID) == OLD_ROOT
    assert server.current_authentication_key(DEVICE_ID) == OLD_AUTH_KEY
    assert server.last_counter(DEVICE_ID) == 0


def test_duplicate_prepare_returns_identical_response(endpoints):
    client, server = endpoints
    _, server_request, response = prepare(client, server)

    duplicate = server.process_request(server_request)

    assert duplicate == dataclasses.replace(
        duplicate,
        authenticator=response.authenticator,
    )
    assert duplicate.response_digest == response.response_digest
    assert server.current_root(DEVICE_ID) == OLD_ROOT


def test_duplicate_confirm_returns_identical_ack(endpoints):
    client, server = endpoints
    prepare(client, server)

    _, server_confirm, client_ack = confirm(client, server)

    duplicate_ack = server.process_confirm(server_confirm)

    assert duplicate_ack.counter == client_ack.request_counter
    assert duplicate_ack.authenticator == client_ack.authenticator


def test_modified_duplicate_confirm_is_rejected(endpoints):
    client, server = endpoints
    prepare(client, server)

    _, server_confirm, _ = confirm(client, server)

    modified = dataclasses.replace(
        server_confirm,
        authenticator=b"X" * 32,
    )

    with pytest.raises(ValueError, match="no pending rekey transaction"):
        server.process_confirm(modified)


def test_invalid_confirm_does_not_commit_root(endpoints):
    client, server = endpoints
    prepare(client, server)

    client_confirm = client.create_confirm()
    invalid_confirm = ServerRekeyConfirm(
        device_id=client_confirm.device_id,
        session_id=client_confirm.session_id,
        epoch=client_confirm.epoch,
        counter=client_confirm.request_counter,
        nonce=client_confirm.nonce,
        response_digest=client_confirm.response_digest,
        authenticator=b"X" * 32,
    )

    with pytest.raises(ValueError, match="confirmation authentication failed"):
        server.process_confirm(invalid_confirm)

    assert server.current_root(DEVICE_ID) == OLD_ROOT
    assert server.current_authentication_key(DEVICE_ID) == OLD_AUTH_KEY
    assert server.last_counter(DEVICE_ID) == 0


def test_invalid_response_does_not_advance_client(endpoints):
    client, server = endpoints
    request = client.create_request(epoch=EPOCH, nonce=NONCE)

    server_request = ServerRekeyRequest(
        device_id=request.device_id,
        session_id=request.session_id,
        epoch=request.epoch,
        counter=request.request_counter,
        nonce=request.nonce,
        transcript_hash=request.transcript_hash,
        authenticator=request.authenticator,
    )
    response = server.process_request(server_request)

    invalid_response = RekeyResponse(
        device_id=response.device_id,
        session_id=response.session_id,
        epoch=response.epoch,
        request_counter=response.counter,
        nonce=response.nonce,
        transcript_hash=response.transcript_hash,
        response_digest=response.response_digest,
        authenticator=b"X" * 32,
    )

    with pytest.raises(ValueError, match="response authentication failed"):
        client.accept_response(invalid_response)

    assert client.bootstrap_seed == OLD_ROOT
    assert client.pending_request == request
    assert server.current_root(DEVICE_ID) == OLD_ROOT


def test_confirm_can_be_retransmitted_without_changing_message(endpoints):
    client, server = endpoints
    prepare(client, server)

    first = client.create_confirm()
    second = client.create_confirm()

    assert first == second


def test_new_prepare_is_blocked_while_transaction_pending(endpoints):
    client, server = endpoints
    prepare(client, server)

    with pytest.raises(RuntimeError, match="already pending"):
        client.create_request(epoch=EPOCH, nonce=b"M" * 12)

    with pytest.raises(ValueError, match="PREPARE authentication failed"):
        server.process_request(
            ServerRekeyRequest(
                device_id=DEVICE_ID,
                session_id=SESSION_ID,
                epoch=EPOCH,
                counter=2,
                nonce=b"M" * 12,
                transcript_hash=TRANSCRIPT_HASH,
                authenticator=b"X" * 32,
            )
        )


@pytest.mark.parametrize("nonce", [b"N" * 11, b"N" * 13, b""])
def test_client_rejects_invalid_transaction_nonce(endpoints, nonce):
    client, _ = endpoints

    with pytest.raises(ValueError, match="nonce"):
        client.create_request(epoch=EPOCH, nonce=nonce)


def test_server_rejects_invalid_prepare_authenticator(endpoints):
    _, server = endpoints

    request = ServerRekeyRequest(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        epoch=EPOCH,
        counter=1,
        nonce=NONCE,
        transcript_hash=TRANSCRIPT_HASH,
        authenticator=b"X" * 32,
    )

    with pytest.raises(ValueError, match="PREPARE authentication failed"):
        server.process_request(request)

    assert server.current_root(DEVICE_ID) == OLD_ROOT
    assert server.last_counter(DEVICE_ID) == 0


def test_confirm_ack_must_be_authenticated_by_new_key(endpoints):
    client, server = endpoints
    prepare(client, server)

    old_client_root = client.bootstrap_seed
    _, _, valid_ack = confirm(client, server, accept_ack=False)

    forged_ack = dataclasses.replace(
        valid_ack,
        authenticator=b"X" * 32,
    )

    with pytest.raises(ValueError, match="acknowledgement authentication failed"):
        client.accept_confirm_ack(forged_ack)

    assert client.bootstrap_seed == old_client_root
    assert client.pending_request is not None

    client.accept_confirm_ack(valid_ack)

    assert client.pending_request is None
    assert client.bootstrap_seed == server.current_root(DEVICE_ID)


def test_stale_counter_is_rejected_after_commit(endpoints):
    client, server = endpoints
    _, server_request, _ = prepare(client, server)
    confirm(client, server)

    with pytest.raises(ValueError, match="PREPARE authentication failed"):
        server.process_request(server_request)
