"""Face unlock using an ordinary webcam (OpenCV, fully on-device).

Enrollment captures ~25 face crops with a Haar-cascade detector and trains
an LBPH (Local Binary Pattern Histogram) recognizer; the model is stored
under the pwvault data directory with 0600 permissions and never leaves the
machine. Unlock streams frames until the recognizer reports N consecutive
matches under the confidence threshold (LBPH: lower = more similar).

Security honesty: plain 2D camera recognition has no depth or liveness
check — a printed photo can defeat it. Treat face unlock as a convenience
gate (see gated.py for what it actually protects), keep the confidence
threshold tight, and rely on the master password / USB keyfile slots as the
real cryptographic factors.

The camera and detector are injectable (``source=``/``detect=``) so the
whole pipeline is testable without hardware.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Iterable, Iterator, Optional, Tuple

from ..errors import ProviderUnavailable
from ..machine import data_dir
from .gated import GatedProvider

if TYPE_CHECKING:
    from ..store import VaultStore

try:
    import cv2 as _cv2
    import numpy as _np
except ImportError:  # pragma: no cover - depends on install
    _cv2 = None
    _np = None

FACE_SIZE = (200, 200)
DEFAULT_THRESHOLD = 60.0  # LBPH confidence; lower is stricter
DEFAULT_SAMPLES = 25
DEFAULT_CONSECUTIVE = 3
DEFAULT_TIMEOUT = 15.0


def _require_cv2():
    if _cv2 is None:
        raise ProviderUnavailable(
            "face unlock needs OpenCV — install with: pip install 'pwvault[face]'"
        )
    if not hasattr(_cv2, "face"):
        raise ProviderUnavailable(
            "this OpenCV build lacks the 'face' contrib module — install opencv-contrib-python"
        )


def default_detector() -> Callable:
    """Largest-face Haar cascade detector: gray image -> (x, y, w, h) or None."""
    _require_cv2()
    cascade = _cv2.CascadeClassifier(_cv2.data.haarcascades + "haarcascade_frontalface_default.xml")
    if cascade.empty():
        raise ProviderUnavailable("failed to load the bundled Haar face cascade")

    def detect(gray) -> Optional[Tuple[int, int, int, int]]:
        faces = cascade.detectMultiScale(gray, scaleFactor=1.1, minNeighbors=5, minSize=(80, 80))
        if len(faces) == 0:
            return None
        return max(faces, key=lambda r: r[2] * r[3])

    return detect


def camera_frames(camera_index: int = 0, timeout: float = DEFAULT_TIMEOUT) -> Iterator:
    """Yield grayscale frames from a webcam for up to *timeout* seconds."""
    _require_cv2()
    cap = _cv2.VideoCapture(camera_index)
    if not cap.isOpened():
        cap.release()
        raise ProviderUnavailable(f"no camera available at index {camera_index}")
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            ok, frame = cap.read()
            if not ok:
                continue
            yield _cv2.cvtColor(frame, _cv2.COLOR_BGR2GRAY)
    finally:
        cap.release()


def _to_gray(frame):
    if frame.ndim == 3:
        return _cv2.cvtColor(frame, _cv2.COLOR_BGR2GRAY)
    return frame


class FaceMatcher:
    """Thin wrapper around the LBPH recognizer with save/load."""

    def __init__(self):
        _require_cv2()
        self.recognizer = _cv2.face.LBPHFaceRecognizer_create()

    def train(self, face_images: Iterable) -> None:
        images = [_cv2.resize(_to_gray(img), FACE_SIZE) for img in face_images]
        self.recognizer.train(images, _np.zeros(len(images), dtype=_np.int32))

    def confidence(self, face_image) -> float:
        _, conf = self.recognizer.predict(_cv2.resize(_to_gray(face_image), FACE_SIZE))
        return float(conf)

    def save(self, path: Path) -> None:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.recognizer.write(str(path))
        try:
            path.chmod(0o600)
        except OSError:
            pass

    @classmethod
    def load(cls, path: Path) -> "FaceMatcher":
        matcher = cls()
        if not Path(path).exists():
            raise ProviderUnavailable(
                f"face model missing at {path} — this slot was enrolled on another machine; "
                "unlock with your master password"
            )
        matcher.recognizer.read(str(path))
        return matcher


def _crop(gray, rect):
    x, y, w, h = rect
    return gray[y : y + h, x : x + w]


class FaceProvider(GatedProvider):
    type_name = "face"
    display_name = "Face recognition"
    silent = False

    @classmethod
    def available(cls) -> Tuple[bool, str]:
        if _cv2 is None:
            return False, "OpenCV not installed (pip install 'pwvault[face]')"
        if not hasattr(_cv2, "face"):
            return False, "OpenCV build lacks the contrib 'face' module"
        return True, ""

    def _model_path(self, store: "VaultStore", slot_id: str) -> Path:
        return data_dir() / "face" / f"{store.vault_id}-{slot_id}.yml"

    def _human_enroll(
        self,
        store: "VaultStore",
        slot_id: str,
        *,
        samples: int = DEFAULT_SAMPLES,
        camera_index: int = 0,
        threshold: float = DEFAULT_THRESHOLD,
        capture_timeout: float = 60.0,
        source: Optional[Iterable] = None,
        detect: Optional[Callable] = None,
        on_status: Optional[Callable[[str], None]] = None,
    ) -> dict:
        _require_cv2()
        detect = detect or default_detector()
        frames = iter(source) if source is not None else camera_frames(camera_index, capture_timeout)
        say = on_status or (lambda msg: None)

        crops = []
        say(f"Look at the camera; capturing {samples} samples — move your head slightly...")
        for frame in frames:
            gray = _to_gray(frame)
            rect = detect(gray)
            if rect is None:
                continue
            crops.append(_cv2.resize(_crop(gray, rect), FACE_SIZE))
            say(f"  captured {len(crops)}/{samples}")
            if len(crops) >= samples:
                break
        if len(crops) < max(5, samples // 3):
            raise ProviderUnavailable(
                f"only captured {len(crops)} usable face samples — improve lighting and try again"
            )

        matcher = FaceMatcher()
        matcher.train(crops)
        model_path = self._model_path(store, slot_id)
        matcher.save(model_path)
        return {
            "model": model_path.name,  # resolved under data_dir()/face at unlock time
            "threshold": float(threshold),
            "camera_index": int(camera_index),
            "samples": len(crops),
        }

    def _human_verify(
        self,
        store: "VaultStore",
        slot: dict,
        *,
        source: Optional[Iterable] = None,
        detect: Optional[Callable] = None,
        timeout: float = DEFAULT_TIMEOUT,
        consecutive: int = DEFAULT_CONSECUTIVE,
        on_status: Optional[Callable[[str], None]] = None,
        **_,
    ) -> bool:
        _require_cv2()
        params = slot["params"]
        matcher = FaceMatcher.load(data_dir() / "face" / params["model"])
        detect = detect or default_detector()
        camera_index = int(params.get("camera_index", 0))
        frames = iter(source) if source is not None else camera_frames(camera_index, timeout)
        threshold = float(params.get("threshold", DEFAULT_THRESHOLD))
        say = on_status or (lambda msg: None)

        say("Look at the camera...")
        hits = 0
        for frame in frames:
            gray = _to_gray(frame)
            rect = detect(gray)
            if rect is None:
                hits = 0
                continue
            conf = matcher.confidence(_crop(gray, rect))
            if conf <= threshold:
                hits += 1
                say(f"  match {hits}/{consecutive} (confidence {conf:.1f})")
                if hits >= consecutive:
                    return True
            else:
                hits = 0
        return False

    def _cleanup(self, store: "VaultStore", slot: dict) -> None:
        model = data_dir() / "face" / slot["params"].get("model", "")
        if model.is_file():
            try:
                model.unlink()
            except OSError:
                pass

    def describe(self, slot: dict) -> str:
        p = slot["params"]
        return (
            f"{self.display_name} (camera {p.get('camera_index', 0)}, "
            f"threshold {p.get('threshold')}, {p.get('samples', '?')} samples)"
        )
