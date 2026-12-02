# SPDX-FileCopyrightText: 2026 CERN.
# SPDX-License-Identifier: MIT

"""Test that linking accounts waits until the user confirms it's them."""

from urllib.parse import urlsplit

from flask import url_for
from invenio_accounts.testutils import login_user_via_session, reauth_user_via_session

from invenio_oauthclient.models import RemoteAccount

USER_EMAIL = "existing@inveniosoftware.org"


def _path(location):
    return urlsplit(location).path


def _get_user(app):
    datastore = app.extensions["invenio-accounts"].datastore
    return datastore.find_user(email=USER_EMAIL)


def test_linked_accounts_page_shows_the_box(views_fixture_with_reauth):
    app = views_fixture_with_reauth
    settings_url = url_for("invenio_oauthclient_settings.index")
    with app.test_client() as client:
        login_user_via_session(client, email=USER_EMAIL)

        page = client.get(settings_url).get_data(as_text=True)
        assert "Manage linked accounts" in page
        assert 'aria-disabled="true"' in page

        reauth_user_via_session(client)
        page = client.get(settings_url).get_data(as_text=True)
        assert "Manage linked accounts" not in page
        assert 'aria-disabled="true"' not in page


def test_connecting_is_locked(views_fixture_with_reauth):
    app = views_fixture_with_reauth
    settings_url = url_for("invenio_oauthclient_settings.index")
    connect_url = url_for(
        "invenio_oauthclient.login", remote_app="test", next=settings_url
    )
    with app.test_client() as client:
        login_user_via_session(client, email=USER_EMAIL)

        # Back to the page with the box, without going to the remote service
        response = client.get(connect_url)
        assert response.status_code == 302
        assert _path(response.location) == settings_url

        reauth_user_via_session(client)
        response = client.get(connect_url)
        assert response.status_code == 302
        assert response.location.startswith("https://foo.bar/oauth/authorize")


def test_logging_in_is_not_locked(views_fixture_with_reauth):
    app = views_fixture_with_reauth
    with app.test_client() as client:
        response = client.get(url_for("invenio_oauthclient.login", remote_app="test"))
        assert response.status_code == 302
        assert response.location.startswith("https://foo.bar/oauth/authorize")


def test_disconnecting_is_locked(views_fixture_with_reauth):
    app = views_fixture_with_reauth
    user = _get_user(app)
    RemoteAccount.create(user.get_id(), "testid", None)
    settings_url = url_for("invenio_oauthclient_settings.index")
    disconnect_url = url_for("invenio_oauthclient.disconnect", remote_app="test")

    with app.test_client() as client:
        login_user_via_session(client, user=user)

        response = client.get(
            disconnect_url, headers={"Referer": f"http://localhost{settings_url}"}
        )
        assert response.status_code == 302
        assert _path(response.location) == settings_url
        assert RemoteAccount.get(user.get_id(), "testid") is not None

        reauth_user_via_session(client)
        client.get(disconnect_url)
        assert RemoteAccount.get(user.get_id(), "testid") is None


def test_rest_linking_and_disconnecting_are_locked(app_rest, models_fixture):
    app = app_rest
    # The REST views check the setting on each request
    app.config["ACCOUNTS_REAUTH_ENABLED"] = True
    user = _get_user(app)
    RemoteAccount.create(user.get_id(), "testid", None)

    with app.test_client() as client:
        login_user_via_session(client, user=user)

        response = client.get(
            url_for("invenio_oauthclient.rest_login", remote_app="test", next="/")
        )
        assert response.status_code == 403

        response = client.get(
            url_for("invenio_oauthclient.rest_disconnect", remote_app="test")
        )
        assert response.status_code == 403
        assert "confirm it's you" in response.get_json()["message"]
        assert RemoteAccount.get(user.get_id(), "testid") is not None
