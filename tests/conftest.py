import pytest


@pytest.fixture(autouse=True)
def isolated_home(tmp_path_factory, monkeypatch):
    """Keep caches and saved names out of the real ~/.reforge."""
    monkeypatch.setenv("REFORGE_HOME", str(tmp_path_factory.mktemp("home")))
    from reforge import binary

    binary._CACHE.clear()
