"""tools/frame.py: any screenshot becomes a 1200x1200 card with the shot centred on it."""

import importlib.util
from pathlib import Path

import pytest

Image = pytest.importorskip("PIL.Image")
spec = importlib.util.spec_from_file_location("frame", Path(__file__).resolve().parent.parent / "tools/frame.py")
frame = importlib.util.module_from_spec(spec)
spec.loader.exec_module(frame)


@pytest.mark.parametrize("size", [(1920, 1080), (400, 900), (3000, 3000)])
@pytest.mark.parametrize("title", ["", "PyGuard 1.3.0: security scanning in VS Code, now with a much longer title"])
def test_card_is_square_and_keeps_the_shot(size, title):
    shot = Image.new("RGB", size, (255, 0, 0))
    card = frame.frame(shot, title)
    assert card.size == (1200, 1200)
    assert card.getpixel((600, 600)) == (255, 0, 0)  # the shot sits in the middle
    assert card.getpixel((5, 5)) != (255, 0, 0)  # the margin is background, not screenshot
