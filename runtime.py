"""Background pieces started from the lifespan: the heartbeat loop, the event
broadcaster and the configuration self-test."""

import alerts
import asyncio
import bridge
import conf
import escalation
import georules
import mikrotik
import playbooks
import siem_export
import texts
import threatintel
from datetime import datetime

from app_core import _PUBLIC_EVENTS, _audit, _auto_block_ignored, _auto_blocked, _auto_hits, _broadcast_queue, _clients, _clients_auth, _is_public_ip, _log_buffer, _notify_block

_geo = {"key": None, "rules": None}


def _geo_reason(ip):
    """Why an address falls under the country/ASN rules of [mikrotik] (None = it does not)."""
    key = (conf.MIKROTIK_GEO_BLOCK_COUNTRIES, conf.MIKROTIK_GEO_BLOCK_ASNS,
           conf.MIKROTIK_GEO_ALLOW_COUNTRIES, conf.MIKROTIK_GEO_ALLOW_ASNS)
    if _geo["key"] != key:
        _geo["key"], _geo["rules"] = key, georules.Rules(*key)
    return _geo["rules"].match(ip)


async def _heartbeat_loop():
    """Send heartbeat to Sentinel every 60 seconds to keep agent ONLINE."""
    while True:
        await asyncio.sleep(60)
        await bridge.send_heartbeat()


async def _broadcaster():
    while True:
        ev = await _broadcast_queue.get()
        if ev.get("type") == "log":
            _log_buffer.append(ev)
        # MikroTik auto-block (HOME instance only): fail2ban ban → immediately,
        # honeypot/proxy attack → after reaching the hit threshold from one IP
        # Webhook events (authorized with the read-only token) are NEVER
        # blocked — otherwise the holder of a read token could get any address
        # blocked on the firewall.
        if (conf.MIKROTIK_AUTO_BLOCK and conf.MIKROTIK_HOST
                and conf.MODE_TYPE == "home"
                and ev.get("type") in ("attack", "ban")
                and ev.get("source") != "webhook"):
            _bip = ev.get("src_ip") or ev.get("ip") or ""
            if (_bip and _bip not in _auto_blocked and _is_public_ip(_bip)
                    and not _auto_block_ignored(_bip)):
                _auto_hits[_bip] = _auto_hits.get(_bip, 0) + 1
                if len(_auto_hits) > 5000:
                    _auto_hits.clear()
                _geo_why = _geo_reason(_bip)
                threshold = 1 if (ev.get("type") == "ban" or _geo_why) else conf.MIKROTIK_AUTO_BLOCK_THRESHOLD
                if _auto_hits[_bip] >= threshold:
                    _auto_blocked.add(_bip)

                    # A honeypot has no legitimate visitors: block for a year.
                    if ev.get("source") == "honeypot":
                        _comment, _tmo = "sentinel-honeypot", ""
                        _desc = f"{conf.MIKROTIK_HONEYPOT_BLOCK_DAYS}d"
                    elif _geo_why:
                        _comment, _tmo = "sentinel-geo", "4w"
                        _desc = f"4w ({_geo_why})"
                    else:
                        _comment, _tmo = "sentinel-auto", "1w"
                        _desc = _tmo

                    async def _do_autoblock(bip=_bip, comment=_comment, tmo=_tmo, description=_desc):
                        if comment == "sentinel-auto":
                            _steps = escalation.parse(conf.MIKROTIK_ESCALATION)
                            if _steps:
                                tmo = description = await asyncio.to_thread(escalation.next_timeout, bip, _steps) or tmo
                        ok, err = await asyncio.to_thread(
                            mikrotik.block_ip, bip, comment, tmo)
                        if ok:
                            _audit("system", "mikrotik_autoblock", bip)
                            await _notify_block(bip, comment, description)
                        else:
                            _auto_blocked.discard(bip)  # retry on the next attack
                            # Previously without a trace: automatic blocking did not work
                            # the whole time and there was nothing about it in the log.
                            print(f"mikrotik: automatic block of {bip} failed: {err}",
                                  flush=True)
                            _audit("system", "mikrotik_autoblock_fail", f"{bip}: {err}"[:200])

                    asyncio.create_task(_do_autoblock())
        # SIEM export — stream of attacks to OpenSearch/Elasticsearch
        if ev.get("type") in ("attack", "ban"):
            siem_export.push({
                "@timestamp": ev.get("ts") or datetime.now().isoformat(),
                "src_ip": ev.get("src_ip") or ev.get("ip"),
                "protocol": ev.get("protocol"), "dst_port": ev.get("dst_port"),
                "country": ev.get("country"), "isp": ev.get("isp"),
                "type": ev.get("type"),
            })
        # Threat-intel: mark known-bad IPs (enriches the event for the globe/UI)
        if ev.get("type") in ("attack", "ban"):
            _ti_ip = ev.get("src_ip") or ev.get("ip") or ""
            if _ti_ip and threatintel.is_known_bad(_ti_ip):
                ev["known_bad"] = True
                # auto-block known-bad on MikroTik (opt-in, HOME only)
                if (conf.THREATINTEL_AUTOBLOCK and conf.MIKROTIK_HOST
                        and ev.get("source") != "webhook"
                        and conf.MODE_TYPE == "home" and _ti_ip not in _auto_blocked
                        and _is_public_ip(_ti_ip) and not _auto_block_ignored(_ti_ip)):
                    _auto_blocked.add(_ti_ip)

                    async def _do_ti_block(bip=_ti_ip):
                        ok, _ = await asyncio.to_thread(
                            mikrotik.block_ip, bip, "sentinel-threatintel", "4w")
                        if ok:
                            _audit("system", "threatintel_autoblock", bip)
                            await _notify_block(bip, "sentinel-threatintel", "4w")
                        else:
                            _auto_blocked.discard(bip)

                    asyncio.create_task(_do_ti_block())

        # Watchlist hit — extra log event + push notifikace
        if ev.get("type") in ("attack", "ban"):
            _watch_ip = ev.get("src_ip") or ev.get("ip") or ""
            if _watch_ip and alerts.is_watched(_watch_ip):
                ev["_watched"] = True
                _wk = dict(ip=_watch_ip, proto=ev.get('protocol', '?'), country=ev.get('country', '?'))
                alerts.notify(texts.t("watch_title"), texts.t("watch_body", **_wk))
                try:
                    _broadcast_queue.put_nowait({
                        "type": "log", "level": "attack", "source": "watchlist",
                        "ts": ev.get("ts") or datetime.now().isoformat(),
                        **texts.log_event("watch_log", **_wk),
                    })
                except asyncio.QueueFull:
                    pass
        # Response playbooky — pravidla → akce (block/notify/tag)
        if ev.get("type") in ("attack", "ban"):
            try:
                playbooks.evaluate(ev)
            except Exception:
                pass
        dead = []
        public = ev.get("type") in _PUBLIC_EVENTS
        for ws in list(_clients):
            if not public and ws not in _clients_auth:
                continue
            try:
                await ws.send_json(ev)
            except Exception:
                dead.append(ws)
        for ws in dead:
            _clients.discard(ws)
            _clients_auth.discard(ws)


# Result of the configuration self-test (filled by _config_selftest, read by /healthz)
_selftest: dict = {"ran": False, "checks": []}


async def _tcp_ok(host: str, port: int, timeout: float = 4.0) -> bool:
    try:
        fut = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(fut, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def _config_selftest():
    """After startup checks reachability of configured hosts; result goes to the log + /healthz."""
    await asyncio.sleep(5)  # nech moduly nastartovat
    checks = []

    async def _check(name: str, enabled: bool, host: str, port: int):
        if not enabled or not host:
            return
        ok = await _tcp_ok(host, port)
        checks.append({"name": name, "host": f"{host}:{port}", "ok": ok})
        if not ok:
            _log_buffer.append({
                "type": "log", "level": "warn", "source": "selftest",
                "ts": datetime.now().isoformat(),
                **texts.log_event("selftest_down", name=name, host=f"{host}:{port}")})

    await _check("mikrotik", bool(conf.MIKROTIK_HOST), conf.MIKROTIK_HOST, 22)
    await _check("proxy", bool(conf.PROXY_SERVER), conf.PROXY_SERVER, 22)
    for h in conf.PIHOLE_HOSTS:
        await _check(f"pihole:{h}", True, h, 443)

    _selftest["ran"] = True
    _selftest["checks"] = checks
    _selftest["ts"] = datetime.now().isoformat()
    bad = [c["name"] for c in checks if not c["ok"]]
    _log_buffer.append({
        "type": "log", "level": "warn" if bad else "good", "source": "selftest",
        "ts": datetime.now().isoformat(),
        **(texts.log_event("selftest_bad", n=len(bad), names=", ".join(bad))
           if bad else texts.log_event("selftest_ok", n=len(checks)))})
