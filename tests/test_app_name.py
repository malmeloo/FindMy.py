"""
Which app a Grand Slam request says it comes from.

Since 2026-12-25 Apple answers ``init`` with ec=-20970 when the request names no app, before it
looks at the account. These read the serialized request, because that is what Apple reads.
"""

from __future__ import annotations

import asyncio
import plistlib
from typing import Any

import pytest

from findmy.reports.account import DEFAULT_APP_NAME, AppleAccount, AsyncAppleAccount
from findmy.reports.anisette import RemoteAnisetteProvider
from findmy.util.http import HttpResponse, HttpSession


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Collect the ``Request`` of every Grand Slam call, answering everything offline."""
    requests: list[dict[str, Any]] = []

    async def request(_self: HttpSession, method: str, _url: str, **kwargs: Any) -> HttpResponse:  # noqa: ANN401
        if method == "GET":
            return HttpResponse(200, b'{"X-Apple-I-MD": "otp", "X-Apple-I-MD-M": "machine"}')
        requests.append(plistlib.loads(kwargs["data"])["Request"])
        return HttpResponse(200, plistlib.dumps({"Response": {}}))

    monkeypatch.setattr(HttpSession, "request", request)
    return requests


def _provider() -> RemoteAnisetteProvider:
    return RemoteAnisetteProvider("http://127.0.0.1:1/")


async def _names_sent_by(account: AsyncAppleAccount, sent: list[dict[str, Any]]) -> list[str]:
    try:
        for step in ("init", "complete"):
            await account._gsa_request({"o": step})  # noqa: SLF001
    finally:
        await account.close()
    assert [request["o"] for request in sent] == ["init", "complete"]
    return [request["cpd"]["capp"] for request in sent]


def test_both_steps_name_the_library_by_default(sent: list[dict[str, Any]]) -> None:
    """A caller that sets nothing still gets past the check."""
    account = AsyncAppleAccount(_provider())

    assert asyncio.run(_names_sent_by(account, sent)) == [DEFAULT_APP_NAME] * 2


def test_both_steps_name_the_callers_app(sent: list[dict[str, Any]]) -> None:
    """The caller's name replaces the library's."""
    account = AsyncAppleAccount(_provider(), app_name="My App")

    assert asyncio.run(_names_sent_by(account, sent)) == ["My App"] * 2


def test_a_restored_account_names_the_app_restoring_it(sent: list[dict[str, Any]]) -> None:
    """Restoring is where a name is easily lost, and re-authentication is where that shows."""
    first = AsyncAppleAccount(_provider(), app_name="The app that signed in")
    stored = first.to_json()
    asyncio.run(first.close())

    account = AsyncAppleAccount.from_json(stored, app_name="My App")

    assert asyncio.run(_names_sent_by(account, sent)) == ["My App"] * 2


def test_the_sync_account_passes_the_name_on(sent: list[dict[str, Any]]) -> None:
    """Both of the sync wrapper's routes: constructing it, and restoring it."""
    built = AppleAccount(_provider(), app_name="My App")
    restored = AppleAccount.from_json(built.to_json(), app_name="My App")

    for account in (built, restored):
        account._evt_loop.run_until_complete(  # noqa: SLF001
            account._asyncacc._gsa_request({"o": "init"})  # noqa: SLF001
        )
        account._evt_loop.run_until_complete(account.close())  # noqa: SLF001

    assert [request["cpd"]["capp"] for request in sent] == ["My App", "My App"]


def test_an_empty_name_is_refused() -> None:
    """Apple counts an empty name as none, which would surface as a wrong Apple ID."""
    with pytest.raises(ValueError, match="app_name"):
        AsyncAppleAccount(_provider(), app_name="")
