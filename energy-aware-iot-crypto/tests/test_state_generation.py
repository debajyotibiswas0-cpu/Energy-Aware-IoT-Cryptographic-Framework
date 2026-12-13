import pytest
from types import SimpleNamespace

from energy_aware_iot_crypto.device.state_generator import (
    GenerationContext,
    StateGenerator,
)


SECRET = b"\x42" * 32
TRANSCRIPT = b"\x53" * 32


def make_context(
    device_id="device-001",
    session_id="session-001",
    transcript_hash=TRANSCRIPT,
):
    return GenerationContext(
        device_id=device_id,
        session_id=session_id,
        transcript_hash=transcript_hash,
    )


def make_generator(
    context=None,
    initial_epoch=0,
    shared_secret=SECRET,
):
    return StateGenerator(
        shared_secret=shared_secret,
        context=context or make_context(),
        initial_epoch=initial_epoch,
    )


def test_identical_instances_generate_identical_states():
    first = make_generator()
    second = make_generator()

    for epoch in range(3):
        assert first.generate(epoch) == second.generate(epoch)


def test_different_device_contexts_produce_different_states():
    first = make_generator(make_context(device_id="device-001"))
    second = make_generator(make_context(device_id="device-002"))

    assert first.generate(0) != second.generate(0)


def test_different_sessions_produce_different_states():
    first = make_generator(
        make_context(
            session_id="session-001",
            transcript_hash=TRANSCRIPT,
        )
    )

    second = make_generator(
        make_context(
            session_id="session-002",
            transcript_hash=bytes.fromhex("54") * 32,
        )
    )

    # Isolate the effect of T_sess while holding Seed_i fixed.
    assert first._seed == second._seed
    assert first.context.session_token != second.context.session_token

    # These keys depend only on Seed_i.
    assert first.whitening_key == second.whitening_key
    assert first._condition_key == second._condition_key

    for epoch in range(3):
        a = first.generate(epoch, whitening_probability=1.0)
        b = second.generate(epoch, whitening_probability=1.0)

        assert a.drbg_output != b.drbg_output
        assert a.auxiliary_output != b.auxiliary_output
        assert a.conditioned_output != b.conditioned_output
        assert a.whitened_output != b.whitened_output
        assert a.temporary_material != b.temporary_material

        assert a.whitening_applied
        assert b.whitening_applied


def test_epochs_must_be_generated_consecutively():
    generator = make_generator()

    generated = generator.generate(0)
    assert generated.epoch == 0
    assert generator.last_epoch == 0

    with pytest.raises(ValueError):
        generator.generate(2)

    with pytest.raises(ValueError):
        generator.generate(0)

    assert generator.last_epoch == 0


def test_checkpoint_restoration_reproduces_next_epoch():
    sender = make_generator(initial_epoch=1)

    sender.generate(1)
    checkpoint = sender.export_checkpoint()
    expected = sender.generate(2)

    receiver = make_generator(initial_epoch=1)
    receiver.restore_checkpoint(checkpoint)
    actual = receiver.generate(2)

    assert actual == expected
    assert receiver.last_epoch == 2


def test_checkpoint_from_another_context_is_rejected():
    original = make_generator()
    checkpoint = original.export_checkpoint()

    different_context = make_generator(
        make_context(device_id="device-002")
    )

    with pytest.raises(ValueError, match="context mismatch"):
        different_context.restore_checkpoint(checkpoint)

    assert different_context.last_epoch == -1


def test_checkpoint_with_invalid_fields_is_rejected():
    generator = make_generator()
    checkpoint = generator.export_checkpoint()
    checkpoint["unexpected_field"] = True

    with pytest.raises(ValueError, match="invalid checkpoint fields"):
        generator.restore_checkpoint(checkpoint)

    assert generator.last_epoch == -1


def test_invalid_generation_epochs_are_rejected():
    generator = make_generator()

    for invalid_epoch in (-1, True, 1.5, "1", 1 << 64):
        with pytest.raises(ValueError):
            generator.generate(invalid_epoch)

    assert generator.last_epoch == -1


def test_failed_auxiliary_restore_rolls_back_entire_checkpoint(monkeypatch):
    target = make_generator()
    target.generate(0)

    source = make_generator()
    source.generate(0)
    source.generate(1)
    checkpoint = source.export_checkpoint()

    before = target.export_checkpoint()

    original_import = target._conditioning.import_auxiliary_state
    failure_injected = {"value": False}

    def fail_import(state):
        if not failure_injected["value"]:
            failure_injected["value"] = True
            raise ValueError("simulated auxiliary restoration failure")
        return original_import(state)

    monkeypatch.setattr(
        target._conditioning,
        "import_auxiliary_state",
        fail_import,
    )

    with pytest.raises(
        ValueError,
        match="simulated auxiliary restoration failure",
    ):
        target.restore_checkpoint(checkpoint)

    assert target.last_epoch == 0
    assert (
        target._drbg_state_tuple(target._drbg.export_state())
        == before["drbg_state"]
    )
    assert (
        target._conditioning.export_auxiliary_state()
        == before["auxiliary_state"]
    )


def test_tampered_checkpoint_drbg_state_is_rejected():
    generator = make_generator()
    generator.generate(0)
    checkpoint = generator.export_checkpoint()

    key, value, counter = checkpoint["drbg_state"]
    checkpoint["drbg_state"] = (bytes.fromhex("aa") * 32, value, counter)

    target = make_generator()
    before = target.export_checkpoint()

    with pytest.raises(ValueError, match="authentication failed"):
        target.restore_checkpoint(checkpoint)

    assert target.export_checkpoint() == before


def test_tampered_checkpoint_auxiliary_state_is_rejected():
    from dataclasses import replace

    generator = make_generator()
    generator.generate(0)
    checkpoint = generator.export_checkpoint()

    checkpoint["auxiliary_state"] = replace(
        checkpoint["auxiliary_state"],
        generated_bytes=checkpoint["auxiliary_state"].generated_bytes + 1,
    )

    target = make_generator()
    before = target.export_checkpoint()

    with pytest.raises(ValueError, match="authentication failed"):
        target.restore_checkpoint(checkpoint)

    assert target.export_checkpoint() == before


def test_tampered_checkpoint_epoch_is_rejected():
    generator = make_generator()
    generator.generate(0)
    checkpoint = generator.export_checkpoint()
    checkpoint["last_epoch"] = 5

    target = make_generator()
    before = target.export_checkpoint()

    with pytest.raises(ValueError, match="authentication failed"):
        target.restore_checkpoint(checkpoint)

    assert target.export_checkpoint() == before


def test_tampered_checkpoint_authenticator_is_rejected():
    generator = make_generator()
    checkpoint = generator.export_checkpoint()
    checkpoint["authenticator"] = bytes(32)

    target = make_generator()
    before = target.export_checkpoint()

    with pytest.raises(ValueError, match="authentication failed"):
        target.restore_checkpoint(checkpoint)

    assert target.export_checkpoint() == before

@pytest.mark.parametrize("epoch", [-1, (1 << 64) - 1])
def test_checkpoint_authentication_supports_epoch_boundaries(epoch):
    generator = make_generator()
    checkpoint = generator.export_checkpoint()

    contents = {
        key: value
        for key, value in checkpoint.items()
        if key != "authenticator"
    }
    contents["last_epoch"] = epoch

    tag = generator._checkpoint_tag(contents)

    assert isinstance(tag, bytes)
    assert len(tag) == 32

def test_checkpoint_key_is_independent_of_generator_seed():
    from energy_aware_iot_crypto.crypto.persistence_keys import (
        derive_persistence_key,
    )

    context = make_context()
    master_rekey_key = b"\xa7" * 32

    expected_key = derive_persistence_key(
        master_rekey_key,
        device_id=context.device_id,
        session_id=context.session_id,
        role="generator",
        purpose="checkpoint-auth",
        session_binding=context.session_token,
    )

    generator = StateGenerator(
        shared_secret=SECRET,
        context=context,
        checkpoint_key=expected_key,
    )

    assert generator._checkpoint_key == expected_key
    assert generator._checkpoint_key != generator._seed

    replacement = StateGenerator(
        shared_secret=bytes.fromhex("43") * 32,
        context=context,
        checkpoint_key=expected_key,
    )

    assert replacement._seed != generator._seed
    assert replacement._checkpoint_key == generator._checkpoint_key

    assert replacement.whitening_key != generator.whitening_key
    assert replacement._condition_key != generator._condition_key

def test_checkpoint_modified_without_shared_secret_is_rejected():
    generator = make_generator()
    generator.generate(0)
    checkpoint = generator.export_checkpoint()

    checkpoint["seed"] = bytes.fromhex("99") * 32

    target = make_generator()

    with pytest.raises(ValueError, match="seed mismatch|authentication failed"):
        target.restore_checkpoint(checkpoint)

    assert target.last_epoch == -1



def test_whitening_key_is_256_bits_and_deterministic():
    first = make_generator()
    second = make_generator()

    assert len(first.whitening_key) == 32
    assert first.whitening_key == second.whitening_key


def test_whitening_key_is_independent_of_device_and_session_context():
    original = make_generator()
    different_device = make_generator(make_context(device_id="device-002"))
    different_session = make_generator(make_context(session_id="session-002"))

    assert original.whitening_key == different_device.whitening_key
    assert original.whitening_key == different_session.whitening_key


def test_checkpoint_restoration_preserves_whitening_key():
    sender = make_generator(initial_epoch=1)
    sender.generate(1)
    checkpoint = sender.export_checkpoint()

    receiver = make_generator(initial_epoch=1)
    receiver.restore_checkpoint(checkpoint)

    assert receiver.whitening_key == sender.whitening_key


def test_checkpoint_restoration_preserves_single_whitening_key():
    sender = make_generator(initial_epoch=1)

    sender.generate(1, whitening_probability=0.5)
    checkpoint = sender.export_checkpoint()

    receiver = make_generator(initial_epoch=1)
    receiver.restore_checkpoint(checkpoint)

    assert receiver.whitening_key == sender.whitening_key
    assert receiver.export_checkpoint() == checkpoint

    for epoch in range(2, 12):
        expected = sender.generate(
            epoch,
            whitening_probability=0.5,
        )

        actual = receiver.generate(
            epoch,
            whitening_probability=0.5,
        )

        assert actual == expected
        assert actual.whitening_applied == expected.whitening_applied

    assert receiver.export_checkpoint() == sender.export_checkpoint()


def test_generator_passes_single_key_and_device_id_to_whitening(monkeypatch):
    captured = {}

    class RecordingWhitening:
        def __init__(self, **kwargs):
            captured.update(kwargs)

        def apply(self, data, **kwargs):
            return SimpleNamespace(data=data, applied=False)

    monkeypatch.setattr(
        "energy_aware_iot_crypto.device.state_generator.Whitening",
        RecordingWhitening,
    )

    generator = make_generator()
    generator.generate(0, whitening_probability=0.5)

    assert captured["whitening_key"] == generator.whitening_key
    assert captured["device_id"] == generator.context.encoded_device_id
    assert "decision_key" not in captured
    assert "decision_context" not in captured



def test_textual_session_identifier_alone_does_not_change_generation():
    first = make_generator(
        make_context(session_id="session-001")
    )

    second = make_generator(
        make_context(session_id="session-002")
    )

    assert first.context != second.context
    assert first.context.session_token == second.context.session_token
    assert first._seed == second._seed

    for epoch in range(3):
        assert first.generate(
            epoch,
            whitening_probability=0.5,
        ) == second.generate(
            epoch,
            whitening_probability=0.5,
        )

    # Textual session identity remains part of checkpoint authentication.
    assert (
        first.export_checkpoint()["authenticator"]
        != second.export_checkpoint()["authenticator"]
    )


def test_different_bootstrap_seeds_change_generated_material():
    first = make_generator(
        shared_secret=SECRET,
    )

    second = make_generator(
        shared_secret=bytes.fromhex("43") * 32,
    )

    assert first.context == second.context
    assert first._seed != second._seed

    assert first.whitening_key != second.whitening_key
    assert first._condition_key != second._condition_key

    for epoch in range(3):
        a = first.generate(epoch, whitening_probability=1.0)
        b = second.generate(epoch, whitening_probability=1.0)

        assert a.drbg_output != b.drbg_output
        assert a.auxiliary_output != b.auxiliary_output
        assert a.conditioned_output != b.conditioned_output
        assert a.whitened_output != b.whitened_output
        assert a.temporary_material != b.temporary_material


@pytest.mark.parametrize(
    "changed_context",
    [
        make_context(session_id="session-002"),
        make_context(
            transcript_hash=bytes.fromhex("54") * 32
        ),
    ],
)
def test_checkpoint_from_another_session_is_rejected(
    changed_context,
):
    sender = make_generator()
    sender.generate(0, whitening_probability=0.5)

    checkpoint = sender.export_checkpoint()

    receiver = make_generator(changed_context)
    before = receiver.export_checkpoint()

    with pytest.raises(ValueError, match="context mismatch"):
        receiver.restore_checkpoint(checkpoint)

    assert receiver.export_checkpoint() == before
    assert receiver.last_epoch == -1


def test_failed_generation_rolls_back_drbg_and_auxiliary_state(
    monkeypatch,
):
    generator = make_generator()
    reference = make_generator()

    assert generator.generate(
        0,
        whitening_probability=0.5,
    ) == reference.generate(
        0,
        whitening_probability=0.5,
    )

    before = generator.export_checkpoint()

    def fail_whitening(*args, **kwargs):
        raise RuntimeError("simulated whitening failure")

    # Whitening executes after both DRBG and auxiliary generation.
    with monkeypatch.context() as patch:
        patch.setattr(
            generator._whitening,
            "apply",
            fail_whitening,
        )

        with pytest.raises(
            RuntimeError,
            match="simulated whitening failure",
        ):
            generator.generate(
                1,
                whitening_probability=0.5,
            )

    assert generator.last_epoch == 0
    assert generator.export_checkpoint() == before

    actual = generator.generate(
        1,
        whitening_probability=0.5,
    )

    expected = reference.generate(
        1,
        whitening_probability=0.5,
    )

    assert actual == expected
    assert generator.export_checkpoint() == reference.export_checkpoint()
