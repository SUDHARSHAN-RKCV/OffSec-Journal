def test_liveness(client):
    response = client.get("/health/live")

    assert response.status_code == 200
    assert response.get_json() == {"status": "ok", "check": "liveness"}


def test_readiness_when_database_is_available(client):
    response = client.get("/health/ready")

    assert response.status_code == 200
    assert response.get_json() == {
        "status": "ok",
        "check": "readiness",
        "dependencies": {"database": "ok"},
    }


def test_api_root(client):
    response = client.get("/api/v1")

    assert response.status_code == 200
    assert response.get_json()["version"] == "2.0.0-dev"
