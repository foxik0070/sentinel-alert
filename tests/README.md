# Sentinel-Alert — Tests

## Running

```bash
# from the project root
python -m pytest tests/ -v

# a single file
python -m pytest tests/test_services.py -v

# quick, without output
python -m pytest tests/ -q
```

## Dependencies

```bash
pip install pytest pytest-asyncio httpx
```

## Files

| File | What it tests |
|---|---|
| `test_services.py` | Service Monitor — backend, API, bridge |
| `conftest.py` | Shared configuration: asyncio mode, FastAPI lifespan suppression |

---

## test_services.py — test overview

### 1. JSON persistence
| Test | What it verifies |
|---|---|
| `test_load_services_empty` | `_load_services()` returns `[]` when the file is missing |
| `test_save_and_load_services` | Saving to and loading back from services.json |
| `test_migrate_domain` | Converting a record from domains.json to the new format |
| `test_migration_from_domains_json` | Automatic migration on first start |

### 2. SQLite helpers
| Test | What it verifies |
|---|---|
| `test_svc_db_store_and_last` | Storing a result + reading it back via `_svc_last()` |
| `test_svc_db_history_order` | History sorted ascending (oldest first) |
| `test_svc_uptime_all_up` | 100% uptime when all records are `up` |
| `test_svc_uptime_half` | 50% uptime with 5/10 `up` |
| `test_svc_uptime_no_data` | `None` for a non-existent service |
| `test_svc_last_no_data` | `None` for a non-existent service |

### 3. Check functions
| Test | What it verifies |
|---|---|
| `test_check_http_success` | HTTP GET returns `up=True` on HTTP 200 |
| `test_check_http_wrong_status` | `up=False` on an unexpected status code |
| `test_check_http_text_not_found` | `up=False` when the body does not contain the expected text |
| `test_check_ping_success` | Ping to 127.0.0.1 returns `up=True` |
| `test_check_ping_failure` | Ping to an unreachable IP returns `up=False` |
| `test_check_tcp_success` | TCP connect to a local port returns `up=True` |
| `test_check_tcp_failure` | TCP connect to a closed port returns `up=False` |
| `test_check_dns_localhost` | DNS resolution of `localhost` returns `up=True` |
| `test_check_heartbeat_no_ping` | `up=False` when no heartbeat has arrived yet |
| `test_check_heartbeat_recent_ping` | `up=True` for a fresh ping |
| `test_check_heartbeat_expired` | `up=False` when the ping arrived too long ago |

### 4. API endpoints
| Test | What it verifies |
|---|---|
| `test_api_services_list_empty` | `GET /api/services` returns `[]` |
| `test_api_services_add_http` | `POST /api/services` adds an HTTP service |
| `test_api_services_add_tcp` | `POST /api/services` adds a TCP service |
| `test_api_services_add_missing_target` | 400 when the URL is missing for HTTP |
| `test_api_services_add_missing_host` | 400 when the host is missing for TCP |
| `test_api_services_delete` | `DELETE /api/services/{id}` removes the service |
| `test_api_services_delete_notfound` | 404 for a non-existent ID |
| `test_api_services_check_all` | `POST /api/services/check` checks all of them |
| `test_api_services_check_one` | `POST /api/services/{id}/check` checks one |
| `test_api_services_check_one_notfound` | 404 for a non-existent ID |
| `test_api_services_settings_get_default` | `GET /api/services/settings` returns the default interval |
| `test_api_services_settings_set` | `POST /api/services/settings` stores a new interval |
| `test_api_services_settings_clamp` | The interval is clamped to max. 60 min |
| `test_api_heartbeat_ping` | `POST /api/heartbeat/{id}` records a ping |
| `test_api_heartbeat_not_found` | 404 for a non-existent ID |
| `test_api_heartbeat_wrong_type` | 404 for a service of a type other than heartbeat |

### 5. Bridge — event translation
| Test | What it verifies |
|---|---|
| `test_bridge_service_down_event` | DOWN event → `status=active` in the bridge payload |
| `test_bridge_service_up_event` | UP event → `status=ok` in the bridge payload |

### 6. State-change tracking
| Test | What it verifies |
|---|---|
| `test_store_check_result_first_run` | First result — no bridge notification |
| `test_store_check_result_state_change` | up→down triggers a bridge notification |
| `test_store_check_result_no_change` | Same state — no notification |

### 7. SSL verify + security check
| Test | What it verifies |
|---|---|
| `test_api_services_add_ssl_verify_false` | A service added with `ssl_verify=False` keeps the field |
| `test_migrate_domain_has_ssl_verify` | Migrated domains have `ssl_verify=True` |
| `test_check_http_ssl_verify_false` | `ssl_verify=False` passes an unverified SSL context to urlopen |
| `test_check_security_good_headers` | All security headers present → status=ok |
| `test_check_security_missing_headers` | Missing headers → fail/warn |
| `test_check_security_http_no_redirect` | HTTP without an HTTPS redirect → fail |
| `test_check_security_hsts_short_maxage` | HSTS max-age < 1 year → warn |

### 8. Preview endpoint
| Test | What it verifies |
|---|---|
| `test_api_preview_http` | `POST /api/services/preview` returns check + security, stores nothing |
| `test_api_preview_ping_no_security` | Ping preview → security=[] |
| `test_api_preview_tcp_no_save` | TCP preview does not store the service |

---

## conftest.py

- **`suppress_lifespan`** — Replaces the FastAPI lifespan with a no-op so background tasks (scanner, service checker, heartbeat loop) do not start. Tests are therefore isolated and fast.
- **`tmp_data_dir`** — Redirects all data paths (`_SVC_PATH`, `DB_PATH`, etc.) to a temporary directory. Each test gets a clean state.
- **`pytest_collection_modifyitems`** — Async tests automatically get `@pytest.mark.asyncio`.
