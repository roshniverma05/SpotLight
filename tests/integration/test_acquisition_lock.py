from concurrent.futures import ThreadPoolExecutor
from threading import Event
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from config.settings import settings
from src.models.repository import RepositoryRef
from src.repository.acquisition import (
    _lock_repository_acquisition,
)


@pytest.fixture
def engine():
    db_engine = create_engine(
        str(settings.DATABASE_URL),
        pool_pre_ping=True,
    )

    assert db_engine.dialect.name == "postgresql"

    yield db_engine

    db_engine.dispose()


@pytest.fixture
def repository():
    return RepositoryRef(
        provider="github",
        owner="test-owner",
        repository="test-repository",
    )


@pytest.mark.parametrize(
    "release_method",
    ["commit", "rollback"],
)
def test_same_repository_lock_contention(
    engine,
    repository,
    release_method,
):
    user_id = uuid4()

    worker_started = Event()
    worker_acquired = Event()

    def second_transaction():
        with Session(engine) as db:
            db.execute(
                text("SET LOCAL lock_timeout = '5s'")
            )

            worker_started.set()

            _lock_repository_acquisition(
                db,
                user_id,
                repository,
            )

            worker_acquired.set()
            db.commit()

    with ThreadPoolExecutor(max_workers=1) as executor:
        with Session(engine) as first_db:

            _lock_repository_acquisition(
                first_db,
                user_id,
                repository,
            )

            future = executor.submit(second_transaction)

            try:
                assert worker_started.wait(timeout=5)

                assert not worker_acquired.wait(
                    timeout=0.5
                )

            finally:
                getattr(first_db, release_method)()

            future.result(timeout=10)

            assert worker_acquired.is_set()


def test_different_users_do_not_block(
    engine,
    repository,
):
    with Session(engine) as first_db:
        with Session(engine) as second_db:

            _lock_repository_acquisition(
                first_db,
                uuid4(),
                repository,
            )

            second_db.execute(
                text("SET LOCAL lock_timeout = '2s'")
            )

            _lock_repository_acquisition(
                second_db,
                uuid4(),
                repository,
            )

            second_db.commit()
            first_db.commit()


def test_different_repositories_do_not_block(
    engine,
    repository,
):
    user_id = uuid4()

    other_repository = RepositoryRef(
        provider="github",
        owner="test-owner",
        repository="another-repository",
    )

    with Session(engine) as first_db:
        with Session(engine) as second_db:

            _lock_repository_acquisition(
                first_db,
                user_id,
                repository,
            )

            second_db.execute(
                text("SET LOCAL lock_timeout = '2s'")
            )

            _lock_repository_acquisition(
                second_db,
                user_id,
                other_repository,
            )

            second_db.commit()
            first_db.commit()