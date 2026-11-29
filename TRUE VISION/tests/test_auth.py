from app.models import User

def test_unauthenticated_routes_redirect_to_login_or_setup(client):
    protected_urls = ["/", "/assets/", "/findings/", "/scanner/import"]
    for url in protected_urls:
        resp = client.get(url, follow_redirects=False)
        assert resp.status_code == 302
        assert "/login" in resp.headers["Location"]

def test_single_admin_setup_restriction(app, client):
    # First visit when no admin exists: /setup is accessible
    resp = client.get("/setup")
    assert resp.status_code == 200

    # Create first admin account
    post_resp = client.post("/setup", data={
        "username": "firstadmin",
        "password": "Password123!",
        "confirm_password": "Password123!"
    }, follow_redirects=False)
    assert post_resp.status_code == 302
    assert "/login" in post_resp.headers["Location"]

    # Attempt to access /setup again or create second admin must redirect to /login
    second_get = client.get("/setup", follow_redirects=False)
    assert second_get.status_code == 302
    assert "/login" in second_get.headers["Location"]

    second_post = client.post("/setup", data={
        "username": "secondadmin",
        "password": "Password123!",
        "confirm_password": "Password123!"
    }, follow_redirects=False)
    assert second_post.status_code == 302

    with app.app_context():
        assert User.query.count() == 1
        assert User.query.first().username == "firstadmin"

def test_login_and_logout_flow(auth_client):
    dash = auth_client.get("/")
    assert dash.status_code == 200
    assert b"Security Assessment Dashboard" in dash.data

    out = auth_client.get("/logout", follow_redirects=True)
    assert out.status_code == 200
    assert b"SentinelX Administrator Sign In" in out.data
