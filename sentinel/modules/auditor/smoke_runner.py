"""
Controlled HTTP Smoke & Mini-Load Test Runner for Sentinel // INFRA & SRE.

Runs bounded, user-triggered concurrent HTTP bursts against a target URL
to observe p50/p95 latency degradation, 429 rate-limiting behavior,
HTTP Cache-Control / CDN cache headers, and 5xx errors before launch.
"""
from __future__ import annotations

import math
import time
import urllib.parse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List

import requests

from sentinel.core.config import settings

MAX_REQUESTS = 40
MAX_CONCURRENCY = 10


def _percentile(sorted_vals: List[float], pct: float) -> int:
    """Compute nearest-rank percentile in milliseconds from sorted latencies."""
    if not sorted_vals:
        return 0
    idx = max(0, min(len(sorted_vals) - 1, math.ceil((pct / 100.0) * len(sorted_vals)) - 1))
    return int(round(sorted_vals[idx]))


def run_smoke_load_test(
    url: str,
    total_requests: int = 20,
    concurrency: int = 5,
    timeout_s: float = 5.0,
) -> Dict[str, Any]:
    """
    Execute a bounded concurrent GET burst against `url`.

    Safety limits: total_requests in [1, 40], concurrency in [1, 10].
    """
    clean_url = (url or "").strip()
    parsed = urllib.parse.urlparse(clean_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("URL inválida: debe comenzar por http:// o https://")

    req_count = max(1, min(MAX_REQUESTS, int(total_requests)))
    workers = max(1, min(MAX_CONCURRENCY, min(req_count, int(concurrency))))
    req_timeout = max(1.0, min(10.0, float(timeout_s)))

    latencies_ms: List[float] = []
    status_counter: Counter[str] = Counter()
    rate_limit_headers_found: set[str] = set()
    cache_control_seen = ""
    cdn_cache_seen = ""
    retry_after_seen = ""

    is_loopback = parsed.hostname in {"localhost", "127.0.0.1", "::1"}

    def _single_probe(_: int) -> Dict[str, Any]:
        t0 = time.perf_counter()
        try:
            with requests.Session() as sess:
                if is_loopback:
                    sess.trust_env = False
                resp = sess.get(
                    clean_url,
                    timeout=req_timeout,
                    allow_redirects=True,
                    headers={"User-Agent": f"{settings.USER_AGENT} SmokeRunner/1.0"},
                )
            elapsed = (time.perf_counter() - t0) * 1000.0
            low_hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return {
                "status": resp.status_code,
                "ms": elapsed,
                "headers": low_hdrs,
            }
        except requests.RequestException:
            elapsed = (time.perf_counter() - t0) * 1000.0
            return {
                "status": 0,
                "ms": elapsed,
                "headers": {},
            }

    t_start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(_single_probe, i) for i in range(req_count)]
        for fut in as_completed(futures):
            res = fut.result()
            code = int(res["status"])
            latencies_ms.append(float(res["ms"]))
            status_counter[str(code)] += 1
            hdrs = res["headers"]
            if hdrs:
                if not cache_control_seen and hdrs.get("cache-control"):
                    cache_control_seen = hdrs["cache-control"]
                if not cdn_cache_seen:
                    cdn_cache_seen = (
                        hdrs.get("cf-cache-status")
                        or hdrs.get("x-vercel-cache")
                        or hdrs.get("x-cache")
                        or ""
                    )
                if not retry_after_seen and hdrs.get("retry-after"):
                    retry_after_seen = hdrs["retry-after"]
                for hk in hdrs:
                    if hk.startswith(("x-ratelimit", "ratelimit")):
                        rate_limit_headers_found.add(hk)

    total_wall_ms = max(1, int(round((time.perf_counter() - t_start) * 1000.0)))
    rps = round(req_count / (total_wall_ms / 1000.0), 2)

    sorted_lat = sorted(latencies_ms)
    lat_min = int(round(sorted_lat[0])) if sorted_lat else 0
    lat_p50 = _percentile(sorted_lat, 50)
    lat_p95 = _percentile(sorted_lat, 95)
    lat_max = int(round(sorted_lat[-1])) if sorted_lat else 0
    lat_avg = int(round(sum(sorted_lat) / len(sorted_lat))) if sorted_lat else 0

    ok_count = sum(v for k, v in status_counter.items() if k.isdigit() and 200 <= int(k) < 400)
    rate_limited_count = status_counter.get("429", 0)
    client_error_count = sum(v for k, v in status_counter.items() if k.isdigit() and 400 <= int(k) < 500 and int(k) != 429)
    server_error_count = sum(v for k, v in status_counter.items() if k.isdigit() and int(k) >= 500)
    network_error_count = status_counter.get("0", 0)

    signals: List[str] = []
    if server_error_count > 0 or network_error_count > 0:
        signals.append(f"{server_error_count} error(es) 5xx y {network_error_count} timeout/red bajo concurrencia.")
        verdict = "Degradación / Errores bajo carga concurrente"
        grade_tone = "fail"
    elif rate_limited_count > 0:
        signals.append(f"Rate limit verificado en vivo: {rate_limited_count}/{req_count} respuestas HTTP 429.")
        verdict = "Rate Limiting activo bajo ráfaga"
        grade_tone = "pass"
    elif ok_count == 0 and client_error_count > 0:
        signals.append(f"Todas las peticiones devolvieron error 4xx ({client_error_count}/{req_count}). Verifica la ruta o autenticación.")
        verdict = "Endpoint devolvió errores 4xx (sin respuestas 2xx/3xx)"
        grade_tone = "warn"
    elif lat_p95 > max(1200, lat_p50 * 2.5 if lat_p50 > 0 else 1200):
        signals.append(f"Cola o cuello de botella: p95 ({lat_p95} ms) subió muy por encima de p50 ({lat_p50} ms).")
        verdict = "Responde 200 OK pero la latencia p95 se dispara bajo concurrencia"
        grade_tone = "warn"
    else:
        signals.append(f"Estable: {ok_count}/{req_count} respuestas 2xx/3xx con p95={lat_p95} ms y 0 errores 5xx.")
        verdict = "Estable en ráfaga controlada"
        grade_tone = "pass"

    if rate_limit_headers_found:
        signals.append(f"Cabeceras detectadas: {', '.join(sorted(rate_limit_headers_found))}.")
    if cache_control_seen or cdn_cache_seen:
        signals.append(
            f"Caché observada: {cdn_cache_seen or 'HTTP'} ({cache_control_seen or 'sin Cache-Control explícito'})."
        )

    k6_script = (
        "import http from 'k6/http';\n"
        "import { check, sleep } from 'k6';\n"
        "export const options = {\n"
        "  stages: [\n"
        "    { duration: '15s', target: 20 },\n"
        "    { duration: '30s', target: 50 },\n"
        "    { duration: '10s', target: 0 },\n"
        "  ],\n"
        "  thresholds: {\n"
        "    http_req_failed: ['rate<0.01'],\n"
        "    http_req_duration: ['p(95)<800'],\n"
        "  },\n"
        "};\n"
        "export default function () {\n"
        f"  const res = http.get('{clean_url}');\n"
        "  check(res, { 'status 200 o 429': (r) => r.status === 200 || r.status === 429 });\n"
        "  sleep(0.3);\n"
        "}"
    )

    return {
        "url": clean_url,
        "total_requests": req_count,
        "concurrency": workers,
        "duration_ms": total_wall_ms,
        "rps": rps,
        "ok_count": ok_count,
        "rate_limited_count": rate_limited_count,
        "client_error_count": client_error_count,
        "server_error_count": server_error_count,
        "network_error_count": network_error_count,
        "status_breakdown": dict(status_counter),
        "latency_ms": {
            "min": lat_min,
            "p50": lat_p50,
            "p95": lat_p95,
            "max": lat_max,
            "avg": lat_avg,
        },
        "headers_detected": {
            "rate_limit_headers": sorted(rate_limit_headers_found),
            "cache_control": cache_control_seen,
            "cdn_cache_status": cdn_cache_seen,
            "retry_after": retry_after_seen,
        },
        "grade_tone": grade_tone,
        "verdict": verdict,
        "signals": signals,
        "k6_script": k6_script,
    }
