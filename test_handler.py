import pytest
import datetime
import math

from handler import execute_action, handle_webhook

DEFAULT_PAYLOAD = {
    "start_date": "2024-01-01",
    "end_date": "2024-06-30",
    "channels": ["stripe", "asaas", "bling", "shopee"],
    "min_anomaly_amount": 500.0,
    "alert_email": "finops-lead@company.com",
    "run_kpi_scoring": True,
}

TENANT_CTX = {}

def test_detect_payout_anomalies_default_payload():
    result = execute_action("detect_payout_anomalies", DEFAULT_PAYLOAD, TENANT_CTX)
    assert result["action"] == "detect_payout_anomalies"
    assert result["status"] in ("anomalies_detected", "no_anomalies")
    assert set(result["channels"]) == {"stripe", "asaas", "bling", "shopee"}
    assert result["period"] == {"start": "2024-01-01", "end": "2024-06-30"}
    # Breakdown must be present for all channels
    breakdown = result["anomaly_breakdown"]
    assert isinstance(breakdown, dict)
    for ch in DEFAULT_PAYLOAD["channels"]:
        assert ch in breakdown
        assert isinstance(breakdown[ch]["count"], int)
        assert isinstance(breakdown[ch]["total_amount"], float)
        assert isinstance(breakdown[ch]["dates"], list)
    # If anomalies, alert_email must be set
    if result["anomaly_count"] > 0:
        assert result["alert_email"] == "finops-lead@company.com"
        # At least one channel must have count > 0
        assert any(breakdown[ch]["count"] > 0 for ch in breakdown)
    else:
        assert result["alert_email"] is None
        assert all(breakdown[ch]["count"] == 0 for ch in breakdown)

def test_forecast_cashflow_trends_and_kpi_edge_cases():
    # Edge case: only one channel, short period, high min_anomaly_amount, no alert_email
    payload = {
        "start_date": "2024-06-01",
        "end_date": "2024-06-07",
        "channels": ["bling"],
        "min_anomaly_amount": 10000.0,
        "run_kpi_scoring": False,
    }
    # Forecast cashflow trends
    result = execute_action("forecast_cashflow_trends", payload, TENANT_CTX)
    assert result["action"] == "forecast_cashflow_trends"
    assert result["status"] == "forecast_generated"
    assert result["channels"] == ["bling"]
    assert "forecasts" in result
    forecasts = result["forecasts"]
    assert "bling" in forecasts
    bling_forecast = forecasts["bling"]
    assert isinstance(bling_forecast["mean"], float)
    assert isinstance(bling_forecast["stdev"], float)
    assert isinstance(bling_forecast["forecast_next_7d"], list)
    assert len(bling_forecast["forecast_next_7d"]) == 7
    for day in bling_forecast["forecast_next_7d"]:
        assert set(day) == {"date", "expected_amount", "lower_bound", "upper_bound"}
        assert isinstance(day["expected_amount"], float)
    # Score executive KPIs with zero anomalies (simulate by high min_anomaly_amount)
    kpi_payload = payload.copy()
    kpi_payload["run_kpi_scoring"] = True
    kpi_payload["alert_email"] = "ops@b2b.com"
    kpi_payload["min_anomaly_amount"] = 1e9  # No anomalies possible
    result2 = execute_action("score_executive_kpis", kpi_payload, TENANT_CTX)
    assert result2["action"] == "score_executive_kpis"
    assert result2["status"] == "kpi_scored"
    kpis = result2["kpi_scores"]
    assert set(kpis) == {"cashflow_margin", "anomaly_rate", "retention_90d", "ltv_cac_ratio"}
    assert 0.0 <= kpis["cashflow_margin"] <= 1.0
    assert kpis["anomaly_rate"] == 0.0
    assert 0.0 <= kpis["retention_90d"] <= 1.0
    assert kpis["ltv_cac_ratio"] >= 0.0
    # KPI status booleans
    status = result2["kpi_status"]
    assert set(status) == {"cashflow_margin", "anomaly_rate", "retention_90d", "ltv_cac_ratio"}
    for v in status.values():
        assert isinstance(v, bool)

def test_handle_webhook_successful():
    # Simulate a webhook event for payment_failed (should map to detect_payout_anomalies)
    event_type = "payment_failed"
    payload = {
        "start_date": "2024-05-01",
        "end_date": "2024-05-31",
        "channels": ["stripe", "asaas"],
        "min_anomaly_amount": 700.0,
        "alert_email": "alerts@company.com",
        "run_kpi_scoring": False,
    }
    tenant_ctx = {}
    result = handle_webhook(event_type, payload, tenant_ctx)
    assert result["handled"] is True
    assert result["event_type"] == event_type
    assert result["action"] == "detect_payout_anomalies"
    assert isinstance(result["result"], dict)
    # The result dict should be a valid detect_payout_anomalies output
    res = result["result"]
    assert res["action"] == "detect_payout_anomalies"
    assert set(res["channels"]) == {"stripe", "asaas"}
    assert res["period"] == {"start": "2024-05-01", "end": "2024-05-31"}
    assert "anomaly_breakdown" in res

def test_invalid_and_boundary_cases():
    # Invalid channels
    payload = DEFAULT_PAYLOAD.copy()
    payload["channels"] = ["stripe", "invalid_channel"]
    with pytest.raises(ValueError):
        execute_action("detect_payout_anomalies", payload, TENANT_CTX)
    # End date before start date
    payload2 = DEFAULT_PAYLOAD.copy()
    payload2["start_date"] = "2024-06-30"
    payload2["end_date"] = "2024-01-01"
    with pytest.raises(ValueError):
        execute_action("detect_payout_anomalies", payload2, TENANT_CTX)
    # Invalid email
    payload3 = DEFAULT_PAYLOAD.copy()
    payload3["alert_email"] = "not-an-email"
    with pytest.raises(ValueError):
        execute_action("detect_payout_anomalies", payload3, TENANT_CTX)
    # Zero-length period (start == end)
    payload4 = DEFAULT_PAYLOAD.copy()
    payload4["start_date"] = payload4["end_date"] = "2024-06-15"
    result = execute_action("detect_payout_anomalies", payload4, TENANT_CTX)
    assert result["period"] == {"start": "2024-06-15", "end": "2024-06-15"}
    assert set(result["channels"]) == {"stripe", "asaas", "bling", "shopee"}
    # Unknown action
    unknown = execute_action("unknown_action", DEFAULT_PAYLOAD, TENANT_CTX)
    assert unknown["status"] == "unknown_action"
    assert "supported_actions" in unknown
    # handle_webhook with unknown event_type
    res = handle_webhook("random_event", {}, {})
    assert res["handled"] is False
    assert res["reason"] == "unrecognized_event_type"
    # handle_webhook with invalid signature
    payload5 = {"foo": "bar"}
    tenant_ctx5 = {
        "webhook_secret": "supersecret",
        "webhook_signature": "wrongsignature"
    }
    res2 = handle_webhook("payment_failed", payload5, tenant_ctx5)
    assert res2["handled"] is False
    assert res2["reason"] == "invalid_signature"
    # handle_webhook with missing args
    with pytest.raises(ValueError):
        handle_webhook(123, {}, {})
    with pytest.raises(ValueError):
        handle_webhook("payment_failed", "notadict", {})
    with pytest.raises(ValueError):
        handle_webhook("payment_failed", {}, "notadict")