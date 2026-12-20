from src.hash import sha256


def test_sha256_abc():
    assert sha256("abc") == (
        "ba7816bf8f01cfea414140de5dae2223"
        "b00361a396177a9cb410ff61f20015ad"
    )


def test_sha256_empty():
    assert sha256("") == (
        "e3b0c44298fc1c149afbf4c8996fb924"
        "27ae41e4649b934ca495991b7852b855"
    )


def test_sha256_long_message():
    assert sha256("a" * 100) == (
        "2816597888e4a0d3a36b82b83316ab3"
        "2680eb8f00f8cd3b904d681246d285a0e"
    )