def test_register_rejects_privileged_role_request(client):
    response = client.post(
        "/api/v1/auth/register",
        json={
            "username": "try-admin",
            "email": "try-admin@example.test",
            "password": "a-long-enough-password",
            "requested_access": "admin",
        },
    )
    assert response.status_code == 400
    assert response.get_json()["error"] == "registration_invalid"


def test_logout_requires_csrf_token(client, app):
    from app.services.identity import bootstrap_admin, seed_rbac_catalog

    with app.app_context():
        seed_rbac_catalog()
        bootstrap_admin("csrf-admin", "csrf-admin@example.test", "a-long-admin-password-123")

    login = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "csrf-admin", "password": "a-long-admin-password-123"},
    )
    assert login.status_code == 200

    rejected = client.post("/api/v1/auth/logout")
    assert rejected.status_code == 403

    accepted = client.post(
        "/api/v1/auth/logout",
        headers={"X-CSRF-Token": login.get_json()["csrf_token"]},
    )
    assert accepted.status_code == 200
