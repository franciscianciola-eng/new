"""Face unlock pipeline with synthetic images and an injected detector —
exercises enrollment, model persistence, and verification without a camera."""

import numpy as np
import pytest

cv2 = pytest.importorskip("cv2")
if not hasattr(cv2, "face"):  # pragma: no cover
    pytest.skip("OpenCV build lacks the contrib 'face' module", allow_module_level=True)

from pwvault.auth.face import FaceMatcher, FaceProvider
from pwvault.errors import AuthFailed, ProviderUnavailable
from pwvault.machine import data_dir
from pwvault.store import VaultStore


def _checkerboard(cell=10):
    tile = np.kron([[255, 0], [0, 255]], np.ones((cell, cell))).astype(np.uint8)
    return np.tile(tile, (10, 10))[:200, :200]


def _gradient():
    return np.tile(np.linspace(0, 255, 200, dtype=np.uint8), (200, 1))


FULL_FRAME = lambda gray: (0, 0, gray.shape[1], gray.shape[0])  # noqa: E731


def test_matcher_separates_textures():
    matcher = FaceMatcher()
    matcher.train([_checkerboard()] * 5)
    assert matcher.confidence(_checkerboard()) < 1.0
    assert matcher.confidence(_gradient()) > 100.0


def test_enroll_and_unlock_with_matching_face(vault, monkeypatch):
    path, _, dek = vault
    store = VaultStore.load(path)
    provider = FaceProvider()
    slot = provider.enroll(
        store,
        dek,
        source=[_checkerboard()] * 12,
        detect=FULL_FRAME,
        samples=10,
        threshold=60.0,
    )
    store.save()

    model = data_dir() / "face" / slot["params"]["model"]
    assert model.is_file()

    store = VaultStore.load(path)
    slot = store.slots_of_type("face")[0]
    assert provider.unlock(store, slot, source=[_checkerboard()] * 5, detect=FULL_FRAME) == dek


def test_wrong_face_rejected(vault):
    path, _, dek = vault
    store = VaultStore.load(path)
    provider = FaceProvider()
    slot = provider.enroll(
        store, dek, source=[_checkerboard()] * 12, detect=FULL_FRAME, samples=10
    )
    with pytest.raises(AuthFailed):
        provider.unlock(store, slot, source=[_gradient()] * 5, detect=FULL_FRAME)


def test_no_face_in_frames_rejected(vault):
    path, _, dek = vault
    store = VaultStore.load(path)
    provider = FaceProvider()
    slot = provider.enroll(
        store, dek, source=[_checkerboard()] * 12, detect=FULL_FRAME, samples=10
    )
    nothing_detected = lambda gray: None  # noqa: E731
    with pytest.raises(AuthFailed):
        provider.unlock(store, slot, source=[_checkerboard()] * 5, detect=nothing_detected)


def test_enroll_needs_enough_samples(vault):
    path, _, dek = vault
    store = VaultStore.load(path)
    provider = FaceProvider()
    with pytest.raises(ProviderUnavailable):
        provider.enroll(store, dek, source=[_checkerboard()] * 2, detect=FULL_FRAME, samples=25)


def test_remove_deletes_model(vault):
    path, _, dek = vault
    store = VaultStore.load(path)
    provider = FaceProvider()
    slot = provider.enroll(
        store, dek, source=[_checkerboard()] * 12, detect=FULL_FRAME, samples=10
    )
    model = data_dir() / "face" / slot["params"]["model"]
    provider.remove(store, slot)
    assert not model.exists()
