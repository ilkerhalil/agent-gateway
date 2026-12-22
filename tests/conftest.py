from collections.abc import Iterator

import pytest

from support import Docket, Grants, Platform, Served


@pytest.fixture(scope="session")
def docket(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Docket]:
    server = Docket(tmp_path_factory.mktemp("docket"))
    yield server
    server.stop()


@pytest.fixture(scope="session")
def platform() -> Iterator[Platform]:
    fake = Platform()
    served = Served(fake.app)
    fake.url = served.url  # type: ignore[attr-defined]
    yield fake
    served.stop()


@pytest.fixture(scope="session")
def grants(tmp_path_factory: pytest.TempPathFactory) -> Grants:
    return Grants(tmp_path_factory.mktemp("grants"))
