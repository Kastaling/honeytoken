import base64
import json
from pathlib import Path

import admin_app
import config_store
import store
import trap_app
from proxy_trust import resolve_client_ip


def _basic_auth() -> dict[str, str]:
    token = base64.b64encode(b"test-admin:test-password").decode()
    return {"Authorization": f"Basic {token}"}


def test_tracked_link_create_and_update():
    link = store.create_tracked_link(
        host="example.com",
        settings={"mode": "error", "status_code": 404},
        label="initial",
    )
    assert link["path"].startswith("/l/")
    updated = store.update_tracked_link(
        link["_id"],
        {"label": "updated", "settings": {"mode": "error", "status_code": 410}},
    )
    assert updated is not None
    assert updated["label"] == "updated"
    assert updated["settings"]["status_code"] == 410


def test_config_save_is_atomic_and_keeps_backup():
    first = config_store.save_config({"timezone": "UTC"})
    second = config_store.save_config({"timezone": "America/Chicago"})
    assert first["timezone"] == "UTC"
    assert second["timezone"] == "America/Chicago"
    backup = Path(config_store.CONFIG_FILE).with_suffix(".json.bak")
    assert json.loads(backup.read_text())["timezone"] == "UTC"


def test_proxy_headers_are_ignored_for_untrusted_peer():
    headers = {"X-Real-IP": "203.0.113.8"}
    assert resolve_client_ip("198.51.100.2", headers.get) == "198.51.100.2"


def test_capture_token_is_required_to_update_hit():
    hit_id = store.add_hit(
        {
            "ip": "203.0.113.8",
            "host": "example.com",
            "path": "/test",
            "method": "GET",
            "capture_token": "expected-token",
        }
    )
    with trap_app.app.test_client() as client:
        client.post("/capture", json={"hit_id": hit_id, "capture_token": "wrong", "language": "en"})
        assert not store.get_hit_by_id(hit_id)["client_fingerprint"]
        client.post(
            "/capture",
            json={"hit_id": hit_id, "capture_token": "expected-token", "language": "en"},
        )
        assert store.get_hit_by_id(hit_id)["client_fingerprint"]["capture_complete"] is True


def test_admin_auth_security_headers_and_health():
    admin_app.validate_admin_auth_config()
    with admin_app.app.test_client() as client:
        assert client.get("/").status_code == 401
        health = client.get("/healthz")
        assert health.status_code == 200
        response = client.get("/", headers=_basic_auth())
        assert response.status_code == 200
        assert response.headers["X-Frame-Options"] == "DENY"
        assert "Content-Security-Policy" in response.headers
        assert b"test-carto-key" in response.data
        status = client.get("/api/status", headers=_basic_auth())
        assert status.status_code == 200
        assert status.json["background"]["capacity"] >= status.json["background"]["workers"]


def test_visitor_groups_aggregate_per_fingerprint():
    store.delete_all()
    fp = "ab" * 32
    for path in ("/one", "/two"):
        hid = store.add_hit({"ip": "203.0.113.8", "host": "example.com", "path": path, "method": "GET"})
        from db import get_session
        from models import Hit
        sess = get_session()
        try:
            hit = sess.query(Hit).filter(Hit.id == hid).first()
            hit.visitor_fp_id = fp
            sess.commit()
        finally:
            sess.close()
    store.add_hit({"ip": "198.51.100.7", "host": "example.com", "path": "/scan", "method": "GET"})

    groups = store.get_visitor_groups()
    assert len(groups) == 2
    by_key = {(g["visitor_fp_id"] or g["ip"]): g for g in groups}
    fp_group = by_key[fp]
    assert fp_group["visits"] == 2
    assert fp_group["path_count"] == 2
    ip_group = by_key["198.51.100.7"]
    assert ip_group["visits"] == 1
    assert ip_group["visitor_fp_id"] == ""
    assert store.get_visitor_groups_count() == 2


def test_admin_dashboard_visitor_grouping_view():
    store.delete_all()
    store.add_hit({"ip": "203.0.113.8", "host": "example.com", "path": "/x", "method": "GET", "country_iso": "NL"})
    with admin_app.app.test_client() as client:
        resp = client.get("/?group=visitor", headers=_basic_auth())
        assert resp.status_code == 200
        assert b"Visits" in resp.data
        assert b"203.0.113.8" in resp.data
        # drilldown: ip-only group links to the ip filter view
        assert b"/?ip=203.0.113.8" in resp.data
        resp_hits = client.get("/?ip=203.0.113.8", headers=_basic_auth())
        assert resp_hits.status_code == 200
        assert b"/x" in resp_hits.data
        # hits-modus unveraendert: treffertabelle + pagination oben und unten
        resp_plain = client.get("/", headers=_basic_auth())
        body = resp_plain.data.decode()
        assert 'id="hits-table"' in body
        assert body.count('class="pagination"') == 2
        # visitor-modus hat ebenfalls pagination oben und unten
        assert resp.data.decode().count('class="pagination"') == 2


def test_country_flags_in_grouping_hits_and_links():
    store.delete_all()
    store.add_hit({"ip": "203.0.113.8", "host": "example.com", "path": "/x", "method": "GET", "country_iso": "NL"})
    store.add_hit({"ip": "198.51.100.7", "host": "example.com", "path": "/y", "method": "GET", "country_iso": "DE"})
    nl_flag = "\U0001f1f3\U0001f1f1"  # regional indicators N+L
    de_flag = "\U0001f1e9\U0001f1ea"  # regional indicators D+E

    groups = store.get_visitor_groups()
    by_ip = {g["ip"]: g for g in groups}
    assert "NL" in by_ip["203.0.113.8"]["country_isos"]
    assert "DE" in by_ip["198.51.100.7"]["country_isos"]

    with admin_app.app.test_client() as client:
        # grouping view: flag per row, whole row carries the drilldown href
        body = client.get("/?group=visitor", headers=_basic_auth()).data.decode()
        assert nl_flag in body
        assert de_flag in body
        assert 'data-href="/?ip=203.0.113.8&amp;no_fp=1"' in body
        # hits list: flag in the location cell
        body_hits = client.get("/", headers=_basic_auth()).data.decode()
        assert nl_flag in body_hits
        # links overview: hit countries per generated link
        link = store.create_tracked_link(
            host="example.com",
            settings={"mode": "error", "status_code": 404},
            label="flagtest",
        )
        store.add_hit({"ip": "203.0.113.8", "host": "example.com", "path": link["path"], "method": "GET", "country_iso": "NL", "link_id": link["_id"]})
        body_links = client.get("/links", headers=_basic_auth()).data.decode()
        assert nl_flag in body_links


def test_provider_display_in_hits_and_grouping():
    store.delete_all()
    store.add_hit({"ip": "203.0.113.8", "host": "example.com", "path": "/x", "method": "GET", "provider": "SCANNER-AS Example"})
    with admin_app.app.test_client() as client:
        body = client.get("/", headers=_basic_auth()).data.decode()
        assert "SCANNER-AS Example" in body
        body_groups = client.get("/?group=visitor", headers=_basic_auth()).data.decode()
        assert "SCANNER-AS Example" in body_groups


def test_ip_drilldown_excludes_fingerprinted_hits():
    store.delete_all()
    fp = "cd" * 32
    store.add_hit({"ip": "203.0.113.8", "host": "example.com", "path": "/scanner", "method": "GET"})
    hid = store.add_hit({"ip": "203.0.113.8", "host": "example.com", "path": "/browser", "method": "GET"})
    from db import get_session
    from models import Hit
    sess = get_session()
    try:
        hit = sess.query(Hit).filter(Hit.id == hid).first()
        hit.visitor_fp_id = fp
        sess.commit()
    finally:
        sess.close()

    # ohne no_fp zeigt der ip-filter beide hits der gleichen ip
    assert store.get_hits_count({"ip_exact": "203.0.113.8"}) == 2
    # mit no_fp nur noch der scanner-hit ohne fingerprint
    assert store.get_hits_count({"ip_exact": "203.0.113.8", "no_fp": True}) == 1

    with admin_app.app.test_client() as client:
        # drilldown aus der gruppenansicht behaelt aktive filter (hier: link)
        body = client.get("/?group=visitor&path=scanner", headers=_basic_auth()).data.decode()
        assert "path=scanner" in body.split('data-href="')[1].split('"')[0] if 'data-href="' in body else False
        # filter-form behaelt den ip-filter beim absenden
        body_ip = client.get("/?ip=203.0.113.8&no_fp=1", headers=_basic_auth()).data.decode()
        assert '<input type="hidden" name="ip" value="203.0.113.8">' in body_ip
        assert '<input type="hidden" name="no_fp" value="1">' in body_ip
        # und der scanner-hit erscheint, der browser-hit nicht
        assert "/scanner" in body_ip
        assert "/browser" not in body_ip


def test_path_filter_accepts_full_url():
    store.delete_all()
    store.add_hit({"ip": "203.0.113.8", "host": "secure.z11.de", "path": "/files/employee-directory-2026.csv", "method": "GET"})
    store.add_hit({"ip": "203.0.113.9", "host": "other.z11.de", "path": "/files/employee-directory-2026.csv", "method": "GET"})
    with admin_app.app.test_client() as client:
        # full url: host and path are extracted, only the matching host shows
        resp = client.get("/?path=https://secure.z11.de/files/employee-directory-2026.csv", headers=_basic_auth())
        assert resp.status_code == 200
        assert b"203.0.113.8" in resp.data
        assert b"203.0.113.9" not in resp.data
        # bare path still works as before and matches across hosts
        resp2 = client.get("/?path=/files/employee-directory-2026.csv", headers=_basic_auth())
        assert b"203.0.113.8" in resp2.data
        assert b"203.0.113.9" in resp2.data
        # schemeless host/path form also splits
        resp3 = client.get("/?path=secure.z11.de/files/employee-directory-2026.csv", headers=_basic_auth())
        assert b"203.0.113.8" in resp3.data
        assert b"203.0.113.9" not in resp3.data


def test_split_url_input():
    assert admin_app._split_url_input("https://secure.z11.de/files/x.csv") == ("secure.z11.de", "/files/x.csv")
    assert admin_app._split_url_input("secure.z11.de/files/x.csv") == ("secure.z11.de", "/files/x.csv")
    assert admin_app._split_url_input("https://secure.z11.de/files/x.csv?a=1#f") == ("secure.z11.de", "/files/x.csv")
    assert admin_app._split_url_input("/plain/path") == (None, None)
    assert admin_app._split_url_input("justtext") == (None, None)
    # hidden-file scanner paths must stay path substrings, not hostnames
    assert admin_app._split_url_input(".svn/wc.db") == (None, None)
    assert admin_app._split_url_input(".env.local") == (None, None)



def test_has_link_filter_hides_scanner_noise():
    store.delete_all()
    link = store.create_tracked_link(host="example.com", settings={"mode": "error", "status_code": 404})
    # hit ueber den koeder-link
    store.add_hit({"ip": "203.0.113.8", "host": "example.com", "path": "/l/" + link["token"], "method": "GET", "link_id": link["_id"]})
    # globaler scanner-hit ohne link
    store.add_hit({"ip": "198.51.100.7", "host": "example.com", "path": "/.env", "method": "GET"})
    with admin_app.app.test_client() as client:
        resp = client.get("/?link=_any", headers=_basic_auth())
        assert resp.status_code == 200
        assert b"203.0.113.8" in resp.data
        assert b"198.51.100.7" not in resp.data
        # store-ebene
        hits = store.get_hits(filters={"has_link": True})
        assert len(hits) == 1
        assert hits[0]["link_id"] == link["_id"]
        # gruppierung respektiert den filter ebenfalls (filter wirken vor aggregation)
        groups = store.get_visitor_groups(filters={"has_link": True})
        assert len(groups) == 1
        # dropdown-option existiert im template
        assert b'value="_any"' in resp.data
        # ohne filter weiterhin beide sichtbar
        resp_all = client.get("/", headers=_basic_auth())
        assert b"198.51.100.7" in resp_all.data



def test_hits_sortable_columns():
    store.delete_all()
    store.add_hit({"ip": "198.51.100.1", "host": "zzz.example.com", "path": "/aaa", "method": "GET", "location_display": "Berlin"})
    store.add_hit({"ip": "203.0.113.2", "host": "aaa.example.com", "path": "/zzz", "method": "GET", "location_display": "Amsterdam"})
    with admin_app.app.test_client() as client:
        # hosts stehen auch im filter-formular: nur den tabellenbereich pruefen
        def table_body(resp):
            body = resp.data.decode()
            return body[body.index('id="hits-table"'):]

        # host asc: aaa-host zuerst
        resp = client.get("/?sort=host&dir=asc", headers=_basic_auth())
        body = table_body(resp)
        assert body.index("aaa.example.com") < body.index("zzz.example.com")
        # host desc: umgekehrt
        resp = client.get("/?sort=host&dir=desc", headers=_basic_auth())
        body = table_body(resp)
        assert body.index("zzz.example.com") < body.index("aaa.example.com")
        # path asc
        resp = client.get("/?sort=path&dir=asc", headers=_basic_auth())
        body = table_body(resp)
        assert body.index("/aaa") < body.index("/zzz")
        # ungueltiger key faellt auf default (time desc) zurueck, kein crash
        resp = client.get("/?sort=nonexistent", headers=_basic_auth())
        assert resp.status_code == 200
        # header sind links mit sort-param
        assert b'sort-link' in resp.data
        assert b"sort=host" in resp.data


def test_visitor_groups_sortable():
    store.delete_all()
    store.add_hit({"ip": "198.51.100.1", "host": "h", "path": "/a", "method": "GET"})
    store.add_hit({"ip": "198.51.100.1", "host": "h", "path": "/b", "method": "GET"})
    store.add_hit({"ip": "203.0.113.9", "host": "h", "path": "/c", "method": "GET"})
    with admin_app.app.test_client() as client:
        # visits desc: die ip mit 2 hits zuerst
        resp = client.get("/?group=visitor&sort=visits&dir=desc", headers=_basic_auth())
        body = resp.data.decode()
        assert body.index("198.51.100.1") < body.index("203.0.113.9")
        # visits asc: umgekehrt
        resp = client.get("/?group=visitor&sort=visits&dir=asc", headers=_basic_auth())
        body = resp.data.decode()
        assert body.index("203.0.113.9") < body.index("198.51.100.1")


def test_links_sortable_columns():
    store.delete_all()
    link_b = store.create_tracked_link(host="example.com", settings={"mode": "error", "status_code": 404}, label="bbb")
    store.create_tracked_link(host="example.com", settings={"mode": "error", "status_code": 404}, label="aaa")
    store.add_hit({"ip": "203.0.113.8", "host": "example.com", "path": "/x", "method": "GET", "link_id": link_b["_id"]})
    with admin_app.app.test_client() as client:
        # label asc: aaa vor bbb
        resp = client.get("/links?sort=link&dir=asc", headers=_basic_auth())
        body = resp.data.decode()
        assert body.index("aaa") < body.index("bbb")
        # total desc: der link mit hit zuerst
        resp = client.get("/links?sort=total&dir=desc", headers=_basic_auth())
        body = resp.data.decode()
        assert body.index("bbb") < body.index("aaa")
        # links-header ebenfalls klickbar
        assert b"sort-link" in resp.data
        # legacy-sort (dropdown) funktioniert weiter
        resp = client.get("/links?sort=oldest", headers=_basic_auth())
        assert resp.status_code == 200
