import math
import json
import hmac
import hashlib
import re
import datetime
import decimal
import statistics
from urllib.parse import urlparse, parse_qs

# --- Domain Constants ---
CHANNELS = {"stripe", "asaas", "bling", "shopee"}
DEFAULT_MIN_ANOMALY_AMOUNT = 500.0
DASHBOARD_NAME = "multi-channel-payout-anomaly-forecast-dashbo"
KPI_THRESHOLDS = {
    "cashflow_margin": 0.12,  # 12%
    "retention_days": 90,
    "ltv_cac_ratio": 3.0,
    "anomaly_rate": 0.02,  # 2%
}

# --- Helper Functions ---

def validate_date(date_str: str) -> datetime.date:
    """Validate and parse ISO date string."""
    try:
        return datetime.datetime.strptime(date_str, "%Y-%m-%d").date()
    except Exception:
        raise ValueError(f"Invalid date format: {date_str}")

def validate_email(email: str) -> bool:
    """Simple RFC5322 email validation."""
    return bool(re.match(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", email))

def mod11_check(number: str) -> bool:
    """Validate CPF/CNPJ using mod-11 checksum."""
    digits = [int(d) for d in re.sub(r'\D', '', number)]
    if len(digits) not in (11, 14):
        return False
    def calc_check(digs, weights):
        s = sum(d*w for d, w in zip(digs, weights))
        r = 11 - (s % 11)
        return 0 if r >= 10 else r
    if len(digits) == 11:  # CPF
        w1 = list(range(10, 1, -1))
        w2 = list(range(11, 1, -1))
        return digits[9] == calc_check(digits[:9], w1) and digits[10] == calc_check(digits[:10], w2)
    else:  # CNPJ
        w1 = [5,4,3,2,9,8,7,6,5,4,3,2]
        w2 = [6] + w1
        return digits[12] == calc_check(digits[:12], w1) and digits[13] == calc_check(digits[:13], w2)

def crc16_ccitt(data: bytes) -> int:
    """CRC16-CCITT (0x1021) for BRCode PIX validation."""
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) if (crc & 0x8000) else (crc << 1)
            crc &= 0xFFFF
    return crc

def verify_hmac_signature(payload: dict, secret: str, signature: str) -> bool:
    """Verify HMAC-SHA256 signature."""
    msg = json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()
    mac = hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(mac, signature)

def compound_interest(principal: float, rate: float, periods: int) -> float:
    """Compound interest calculation."""
    return float(decimal.Decimal(principal) * (decimal.Decimal(1) + decimal.Decimal(rate)) ** periods)

def calculate_marketplace_fees(amount: float, channel: str) -> dict:
    """Calculate fee/tax/margin breakdown for a channel."""
    rates = {
        "stripe": {"fee": 0.019, "tax": 0.0038, "fixed": 0.30},
        "asaas": {"fee": 0.015, "tax": 0.002, "fixed": 0.25},
        "bling": {"fee": 0.012, "tax": 0.0025, "fixed": 0.20},
        "shopee": {"fee": 0.025, "tax": 0.004, "fixed": 0.35},
    }
    r = rates.get(channel, {"fee": 0.02, "tax": 0.003, "fixed": 0.30})
    fee = amount * r["fee"] + r["fixed"]
    tax = amount * r["tax"]
    margin = amount - fee - tax
    return {"fee": round(fee, 2), "tax": round(tax, 2), "margin": round(margin, 2)}

def cohort_retention_curve(events: list[dict], cohort_days: int = 90) -> float:
    """Calculate cohort retention rate over N days."""
    if not events:
        return 0.0
    joined = [e for e in events if e.get("event") == "user_joined"]
    retained = [e for e in events if e.get("event") == "user_active" and (e["date"] - e["join_date"]).days <= cohort_days]
    if not joined:
        return 0.0
    return len(retained) / len(joined)

def ltv_cac_ratio(ltv: float, cac: float) -> float:
    """Compute LTV/CAC ratio."""
    if cac <= 0:
        return float('inf')
    return ltv / cac

def parse_bigquery_event_type(event_type: str) -> str:
    """Classify event type for webhook handling."""
    et = event_type.lower()
    if "payment_failed" in et or "overdue" in et:
        return "detect_payout_anomalies"
    if "paid" in et or "payment_succeeded" in et:
        return "forecast_cashflow_trends"
    if "kpi" in et or "score" in et:
        return "score_executive_kpis"
    return "unknown"

def _simulate_bigquery_fetch(payload: dict, action: str) -> dict:
    """Simulate BigQuery data fetch for offline mode."""
    start = validate_date(payload["start_date"])
    end = validate_date(payload["end_date"])
    days = (end - start).days + 1
    channels = payload.get("channels", list(CHANNELS))
    data = []
    for ch in channels:
        for i in range(days):
            dt = start + datetime.timedelta(days=i)
            base = 1000 + (hash(ch) % 500) + (i % 7) * 50
            anomaly = (i % 17 == 0) and base > payload.get("min_anomaly_amount", DEFAULT_MIN_ANOMALY_AMOUNT)
            data.append({
                "date": dt.isoformat(),
                "channel": ch,
                "amount": float(base + (300 if anomaly else 0)),
                "anomaly": anomaly,
            })
    return {"rows": data}

def _fetch_bigquery_data(payload: dict, action: str, tenant_ctx: dict) -> dict:
    """Fetch BigQuery data using access_token if present."""
    access_token = tenant_ctx.get("access_token")
    if not access_token:
        return _simulate_bigquery_fetch(payload, action)
    import httpx
    endpoint = tenant_ctx.get("bigquery_api_url", "https://bigquery.googleapis.com/v2/query")
    headers = {"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"}
    query = {
        "action": action,
        "payload": payload,
        "dashboard": DASHBOARD_NAME,
    }
    resp = httpx.post(endpoint, headers=headers, json=query, timeout=15)
    resp.raise_for_status()
    return resp.json()

# --- Main Action Executor ---

def execute_action(action: str, payload: dict, tenant_ctx: dict) -> dict:
    """
    Execute a supported dashboard action with validated payload and tenant context.
    """
    if not isinstance(payload, dict) or not isinstance(action, str) or not isinstance(tenant_ctx, dict):
        raise ValueError("Invalid argument types for execute_action.")

    action = action.lower()
    channels = payload.get("channels", list(CHANNELS))
    if not all(isinstance(ch, str) and ch.lower() in CHANNELS for ch in channels):
        raise ValueError("Invalid channels in payload.")

    start_date = validate_date(payload.get("start_date", "2024-01-01"))
    end_date = validate_date(payload.get("end_date", "2024-06-30"))
    if end_date < start_date:
        raise ValueError("end_date must not be before start_date.")

    min_anomaly_amount = float(payload.get("min_anomaly_amount", DEFAULT_MIN_ANOMALY_AMOUNT))
    alert_email = payload.get("alert_email", "")
    if alert_email and not validate_email(alert_email):
        raise ValueError("Invalid alert_email.")

    run_kpi_scoring = bool(payload.get("run_kpi_scoring", False))

    # Fetch data (simulate or real)
    data = _fetch_bigquery_data(payload, action, tenant_ctx)
    rows = data.get("rows", [])

    if action == "detect_payout_anomalies":
        anomalies = [r for r in rows if r.get("anomaly") and r["amount"] >= min_anomaly_amount]
        breakdown = {}
        for ch in channels:
            ch_anomalies = [a for a in anomalies if a["channel"] == ch]
            breakdown[ch] = {
                "count": len(ch_anomalies),
                "total_amount": round(sum(a["amount"] for a in ch_anomalies), 2),
                "dates": [a["date"] for a in ch_anomalies],
            }
        status = "anomalies_detected" if anomalies else "no_anomalies"
        return {
            "action": action,
            "status": status,
            "anomaly_count": len(anomalies),
            "anomaly_breakdown": breakdown,
            "alert_email": alert_email if anomalies else None,
            "channels": channels,
            "period": {"start": start_date.isoformat(), "end": end_date.isoformat()},
        }

    elif action == "forecast_cashflow_trends":
        channel_forecasts = {}
        for ch in channels:
            ch_rows = [r for r in rows if r["channel"] == ch]
            amounts = [r["amount"] for r in ch_rows]
            if not amounts:
                continue
            mean = statistics.mean(amounts)
            stdev = statistics.stdev(amounts) if len(amounts) > 1 else 0.0
            forecast = [{"date": (end_date + datetime.timedelta(days=i+1)).isoformat(),
                        "expected_amount": round(mean, 2),
                        "lower_bound": round(mean - stdev, 2),
                        "upper_bound": round(mean + stdev, 2)} for i in range(7)]
            channel_forecasts[ch] = {
                "mean": round(mean, 2),
                "stdev": round(stdev, 2),
                "forecast_next_7d": forecast,
            }
        return {
            "action": action,
            "status": "forecast_generated",
            "channels": channels,
            "forecasts": channel_forecasts,
            "period": {"start": start_date.isoformat(), "end": end_date.isoformat()},
        }

    elif action == "score_executive_kpis":
        total_amount = sum(r["amount"] for r in rows)
        total_margin = sum(calculate_marketplace_fees(r["amount"], r["channel"])["margin"] for r in rows)
        anomaly_count = sum(1 for r in rows if r.get("anomaly"))
        anomaly_rate = anomaly_count / len(rows) if rows else 0.0
        
        # Simulated cohort and LTV/CAC
        cohort_events = [{"event": "user_joined", "date": start_date, "join_date": start_date}] * 100
        cohort_events += [{"event": "user_active", "date": end_date, "join_date": start_date}] * 80
        retention = cohort_retention_curve(cohort_events, KPI_THRESHOLDS["retention_days"])
        
        ltv = total_margin / total_amount * 100 if total_amount else 0.0
        cac = 100.0  # Simulated
        ltv_cac = ltv_cac_ratio(ltv, cac)
        
        kpi_scores = {
            "cashflow_margin": round(total_margin / total_amount, 4) if total_amount else 0.0,
            "anomaly_rate": round(anomaly_rate, 4),
            "retention_90d": round(retention, 4),
            "ltv_cac_ratio": round(ltv_cac, 2),
        }
        kpi_status = {
            "cashflow_margin": kpi_scores["cashflow_margin"] >= KPI_THRESHOLDS["cashflow_margin"],
            "anomaly_rate": kpi_scores["anomaly_rate"] <= KPI_THRESHOLDS["anomaly_rate"],
            "retention_90d": kpi_scores["retention_90d"] >= 0.8,
            "ltv_cac_ratio": kpi_scores["ltv_cac_ratio"] >= KPI_THRESHOLDS["ltv_cac_ratio"],
        }
        return {
            "action": action,
            "status": "kpi_scored",
            "kpi_scores": kpi_scores,
            "kpi_status": kpi_status,
            "channels": channels,
            "period": {"start": start_date.isoformat(), "end": end_date.isoformat()},
        }

    else:
        return {
            "action": action,
            "status": "unknown_action",
            "message": f"Action '{action}' is not supported.",
            "supported_actions": ["detect_payout_anomalies", "forecast_cashflow_trends", "score_executive_kpis"],
        }

# --- Webhook Handler ---

def handle_webhook(event_type: str, payload: dict, tenant_ctx: dict) -> dict:
    """
    Handle incoming webhook events, classify, and process using domain logic.
    """
    if not isinstance(event_type, str) or not isinstance(payload, dict) or not isinstance(tenant_ctx, dict):
        raise ValueError("Invalid argument types for handle_webhook.")

    classified_action = parse_bigquery_event_type(event_type)
    if classified_action == "unknown":
        return {"handled": False, "event_type": event_type, "reason": "unrecognized_event_type"}

    secret = tenant_ctx.get("webhook_secret")
    signature = tenant_ctx.get("webhook_signature")
    if secret and signature:
        if not verify_hmac_signature(payload, secret, signature):
            return {"handled": False, "event_type": event_type, "reason": "invalid_signature"}

    action_payload = {
        "start_date": payload.get("start_date", datetime.date.today().isoformat()),
        "end_date": payload.get("end_date", datetime.date.today().isoformat()),
        "channels": payload.get("channels", list(CHANNELS)),
        "min_anomaly_amount": payload.get("min_anomaly_amount", DEFAULT_MIN_ANOMALY_AMOUNT),
        "alert_email": payload.get("alert_email", tenant_ctx.get("alert_email", "")),
        "run_kpi_scoring": payload.get("run_kpi_scoring", False),
    }
    result = execute_action(classified_action, action_payload, tenant_ctx)
    return {"handled": True, "event_type": event_type, "action": classified_action, "result": result}