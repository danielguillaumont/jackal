"""§2.2 invariant: the deepfake/vishing trainer is detection + training only.

No code path may generate, clone or synthesize a voice, face or likeness. These tests assert:
  * no speech/voice/face/media-generation library is a dependency or imported anywhere in `app/`;
  * no source in `app/` calls audio/video encoders or synthesis APIs;
  * no API route serves or accepts media — the trainer exposes JSON transcripts only;
  * the trainer only reads its fixture from `fixtures/vishing_samples/`, and any audio ever added
    there must come with a maintainer-recorded provenance file.
"""

from __future__ import annotations

import ast
import re
import tomllib
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.modules.bianca import trainer

APP_DIR = Path(__file__).resolve().parents[1] / "app"
PYPROJECT = Path(__file__).resolve().parents[1] / "pyproject.toml"

# Libraries whose purpose is producing or transforming voice / face / media.
MEDIA_GENERATION_LIBS = {
    "pyttsx3",
    "gtts",
    "tts",
    "coqui",
    "bark",
    "tortoise",
    "elevenlabs",
    "piper",
    "espnet",
    "speechbrain",
    "openvoice",
    "so_vits_svc",
    "rvc",
    "voicecraft",
    "styletts2",
    "xtts",
    "torchaudio",
    "librosa",
    "soundfile",
    "pydub",
    "wave",
    "audioop",
    "simpleaudio",
    "pyaudio",
    "moviepy",
    "cv2",
    "opencv",
    "imageio",
    "ffmpeg",
    "av",
    "insightface",
    "deepfacelab",
    "faceswap",
    "roop",
    "diffusers",
    "dlib",
    "mediapipe",
    "pil",
    "pillow",
    "transformers",
}

# Calls / strings that would indicate synthesis or media encoding.
SYNTHESIS_PATTERNS = re.compile(
    r"text_to_speech|tts\(|synthesi[sz]e_(speech|voice|audio)|clone_voice|voice_clone|"
    r"face_?swap|generate_(audio|voice|video|face|likeness)|ffmpeg|\.wav\b|\.mp3\b|audio/|video/",
    re.IGNORECASE,
)


def _top_imports(source: str) -> set[str]:
    mods: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            mods |= {a.name.split(".")[0].lower() for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            mods.add(node.module.split(".")[0].lower())
    return mods


def _app_sources() -> list[Path]:
    return sorted(APP_DIR.rglob("*.py"))


def test_no_media_generation_dependency() -> None:
    project = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))["project"]
    deps = list(project.get("dependencies", []))
    for extra in project.get("optional-dependencies", {}).values():
        deps += extra
    names = {re.split(r"[\[<>=!~; ]", d, maxsplit=1)[0].lower().replace("-", "_") for d in deps}
    assert not names & MEDIA_GENERATION_LIBS, names & MEDIA_GENERATION_LIBS


def test_no_media_generation_import_in_app() -> None:
    offenders = {}
    for p in _app_sources():
        found = _top_imports(p.read_text(encoding="utf-8")) & MEDIA_GENERATION_LIBS
        if found:
            offenders[str(p.relative_to(APP_DIR))] = sorted(found)
    assert not offenders, f"media-generation imports found: {offenders}"


def test_no_synthesis_or_media_encoding_calls_in_app() -> None:
    hits = []
    for p in _app_sources():
        tree = ast.parse(p.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            # Only scan executable strings/names, not the docstrings that describe the invariant.
            if isinstance(node, ast.Call):
                text = ast.unparse(node.func)
                if SYNTHESIS_PATTERNS.search(text + "("):
                    hits.append(f"{p.name}: {text}")
            if isinstance(node, ast.FunctionDef) and SYNTHESIS_PATTERNS.search(node.name):
                hits.append(f"{p.name}: def {node.name}")
    assert not hits, hits


def test_no_route_serves_or_accepts_media(client: TestClient) -> None:
    spec = client.get("/openapi.json").json()
    for path, ops in spec["paths"].items():
        assert not re.search(r"audio|voice_clone|synth|deepfake/generate|tts", path, re.I), path
        for method, op in ops.items():
            for content in (op.get("requestBody", {}).get("content", {}),):
                for mime in content:
                    assert not mime.startswith(("audio/", "video/", "image/")), (method, path)
                    assert mime != "multipart/form-data", f"no uploads: {method} {path}"
            for resp in op.get("responses", {}).values():
                for mime in resp.get("content", {}):
                    assert not mime.startswith(("audio/", "video/")), (method, path, mime)


def test_trainer_reads_only_its_fixture_directory() -> None:
    assert trainer.samples_dir() == get_settings().fixtures_dir / "vishing_samples"
    source = Path(trainer.__file__).read_text(encoding="utf-8")
    assert "write_bytes" not in source and "write_text" not in source
    assert "open(" not in source.replace("read_text(", "")


def test_any_bundled_audio_has_recorded_provenance() -> None:
    """Audio may only ever be added by the maintainer, with provenance recorded alongside."""
    d = trainer.samples_dir()
    media = [
        p for p in d.iterdir() if p.suffix.lower() in {".wav", ".mp3", ".ogg", ".m4a", ".flac"}
    ]
    if media:
        assert (d / "provenance.json").exists(), "audio fixtures require provenance.json"
