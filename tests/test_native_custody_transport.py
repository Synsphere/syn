"""Synthetic transport tests; actual native locking runs in ci_operator_native."""
import sys
import threading
from types import SimpleNamespace

import pytest

from syn.operator import custody
from syn_client.operator_protocol import SynProtocolError


@pytest.fixture
def service(monkeypatch):
    state = SimpleNamespace(value="first", collection_locked=False, item_locked=False,
                            duplicates=False, encrypted=True, connections=[], sessions=[], reads=0)

    class Connection:
        def __init__(self):
            self.thread = threading.get_ident()
            self.closed = False
            state.connections.append(self)

        def close(self):
            assert self.thread == threading.get_ident() and not self.closed
            self.closed = True

    class Item:
        def __init__(self, session):
            self.session = session

        def is_locked(self):
            return state.item_locked

        def get_secret(self):
            assert self.session is not None and self.session.encrypted
            state.reads += 1
            return state.value.encode()

    class Collection:
        def __init__(self, connection, *, session=None):
            assert connection.thread == threading.get_ident() and not connection.closed
            self.connection, self.session = connection, session

        def is_locked(self):
            return state.collection_locked

        def search_items(self, attributes):
            assert attributes == {"service": "fixture", "username": "account"}
            return [] if state.value is None else [Item(self.session)] * (2 if state.duplicates else 1)

    def session(connection):
        assert not connection.closed
        result = SimpleNamespace(encrypted=state.encrypted)
        state.sessions.append(result)
        return result

    monkeypatch.setitem(sys.modules, "secretstorage", SimpleNamespace(dbus_init=Connection, Collection=Collection))
    monkeypatch.setitem(sys.modules, "secretstorage.util", SimpleNamespace(open_session=session))
    return state


def read():
    return custody._NoninteractiveSecretService().get_password("fixture", "account")


def test_nested_request_reuses_transport_but_observes_updated_and_missing_secrets(service):
    with custody.credential_transport():
        assert read() == "first"
        service.value = "changed"
        with custody.credential_transport():
            assert read() == "changed"
        service.value = None
        assert read() is None
        assert len(service.connections) == len(service.sessions) == 1
        assert not service.connections[0].closed
    assert service.connections[0].closed
    service.value = "new request"
    assert read() == "new request"
    assert len(service.connections) == len(service.sessions) == 2
    assert all(c.closed for c in service.connections)


@pytest.mark.parametrize("field", ["collection_locked", "item_locked", "duplicates"])
def test_native_lock_or_ambiguous_entry_is_checked_again_inside_the_scope(service, field):
    with pytest.raises(SynProtocolError):
        with custody.credential_transport():
            assert read() == "first"
            setattr(service, field, True)
            read()
    assert service.reads == 1 and service.connections[0].closed
    setattr(service, field, False)
    assert read() == "first"
    assert len(service.connections) == 2


def test_plain_session_refused_before_any_secret_is_read(service):
    service.encrypted = False
    with pytest.raises(SynProtocolError, match="encrypted"):
        read()
    assert service.reads == 0 and service.connections[0].closed


def test_exception_closes_transport_and_the_next_request_gets_a_fresh_session(service):
    with pytest.raises(RuntimeError):
        with custody.credential_transport():
            assert read() == "first"
            raise RuntimeError("synthetic interruption")
    assert service.connections[0].closed
    assert read() == "first"
    assert len(service.connections) == len(service.sessions) == 2


def test_concurrent_request_threads_never_share_a_connection_or_session(service):
    barrier, errors = threading.Barrier(2), []

    def worker():
        try:
            with custody.credential_transport():
                assert read() == "first"
                barrier.wait(2)
                assert read() == "first"
        except BaseException as error:
            errors.append(error)

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(3)
        assert not thread.is_alive()
    assert not errors
    assert len(service.connections) == len(service.sessions) == 2
    assert len({c.thread for c in service.connections}) == 2
    assert all(c.closed for c in service.connections)


def test_forked_process_cannot_reuse_an_inherited_transport(service, monkeypatch):
    with custody.credential_transport():
        assert read() == "first"
        original = custody.os.getpid()
        with monkeypatch.context() as patch:
            patch.setattr(custody.os, "getpid", lambda: original + 1)
            with pytest.raises(SynProtocolError, match="fork"):
                read()
        assert read() == "first"
    assert service.connections[0].closed
