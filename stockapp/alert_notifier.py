"""IST market-window scheduler plus Telegram and WhatsApp alert/summary delivery."""

from __future__ import annotations

import os
import tomllib
from datetime import datetime, time, timedelta
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import requests

IST = ZoneInfo("Asia/Kolkata")
NEWS_WINDOW_START = time(8, 30)
MARKET_OPEN_TIME = time(9, 15)
MARKET_CLOSE_TIME = time(15, 30)


def now_ist() -> datetime:
    """Return the current timezone-aware datetime in IST."""
    return datetime.now(IST)


def market_session_status(current: datetime | None = None) -> dict[str, Any]:
    """Evaluate whether IST time is inside the 08:30-15:30 news and 09:15-15:30 live windows."""
    dt = current.astimezone(IST) if current else now_ist()
    is_weekday = dt.weekday() < 5
    current_t = dt.time()
    in_news_window = is_weekday and NEWS_WINDOW_START <= current_t <= MARKET_CLOSE_TIME
    in_live_market = is_weekday and MARKET_OPEN_TIME <= current_t <= MARKET_CLOSE_TIME

    if not is_weekday:
        phase = "Weekend (Market Closed)"
    elif current_t < NEWS_WINDOW_START:
        phase = "Pre-Session (Opens 08:30 IST)"
    elif current_t < MARKET_OPEN_TIME:
        phase = "Morning News & Prep (08:30–09:15 IST)"
    elif current_t <= MARKET_CLOSE_TIME:
        phase = "Live Market Hours (09:15–15:30 IST)"
    else:
        phase = "Post-Market Closed (After 15:30 IST)"

    return {
        "timestamp_ist": dt.strftime("%Y-%m-%d %H:%M:%S IST"),
        "is_weekday": is_weekday,
        "in_news_window": in_news_window,
        "in_live_market": in_live_market,
        "phase": phase,
    }


def _read_alerts_toml() -> dict[str, Any]:
    path = Path(__file__).resolve().parent / ".streamlit" / "secrets.toml"
    if not path.is_file():
        return {}
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle).get("alerts", {}) or {}
    except (OSError, tomllib.TOMLDecodeError):
        return {}


def load_alert_config_defaults() -> dict[str, str]:
    """Load optional Telegram/WhatsApp defaults from env, st.secrets, or secrets.toml."""
    section: dict[str, Any] = {}
    try:
        import streamlit as st

        st_section = st.secrets.get("alerts", {})
        if isinstance(st_section, dict):
            section = dict(st_section)
    except Exception:
        pass
    if not section:
        section = _read_alerts_toml()

    def _pick(key: str, env_name: str) -> str:
        return (
            os.environ.get(env_name, "").strip()
            or str(section.get(key, "") or "").strip()
        )

    return {
        "telegram_bot_token": _pick("telegram_bot_token", "TELEGRAM_BOT_TOKEN"),
        "telegram_chat_id": _pick("telegram_chat_id", "TELEGRAM_CHAT_ID"),
        "whatsapp_provider": _pick("whatsapp_provider", "WHATSAPP_PROVIDER") or "Twilio",
        "twilio_account_sid": _pick("twilio_account_sid", "TWILIO_ACCOUNT_SID"),
        "twilio_auth_token": _pick("twilio_auth_token", "TWILIO_AUTH_TOKEN"),
        "twilio_whatsapp_from": _pick("twilio_whatsapp_from", "TWILIO_WHATSAPP_FROM") or "whatsapp:+14155238886",
        "whatsapp_to": _pick("whatsapp_to", "WHATSAPP_TO"),
        "meta_access_token": _pick("meta_access_token", "WHATSAPP_ACCESS_TOKEN"),
        "meta_phone_number_id": _pick("meta_phone_number_id", "WHATSAPP_PHONE_NUMBER_ID"),
    }


def _normalize_twilio_whatsapp(number: str) -> str:
    clean = (number or "").strip()
    if not clean:
        return ""
    if clean.lower().startswith("whatsapp:"):
        return clean
    if not clean.startswith("+"):
        clean = "+" + clean.lstrip("0")
    return f"whatsapp:{clean}"


def _normalize_meta_phone(number: str) -> str:
    clean = (number or "").strip()
    if clean.lower().startswith("whatsapp:"):
        clean = clean.split(":", 1)[1]
    return "".join(ch for ch in clean if ch.isdigit())


def send_telegram_message(
    bot_token: str,
    chat_id: str,
    text: str,
    timeout: int = 15,
) -> dict[str, Any]:
    """Send an alert or summary message via the official Telegram Bot API."""
    token = (bot_token or "").strip()
    target_chat = (chat_id or "").strip()
    if not token or not target_chat:
        return {"ok": False, "channel": "Telegram", "error": "Telegram bot token and chat ID are required."}

    url = f"https://api.telegram.org/bot{token}/sendMessage"
    try:
        response = requests.post(
            url,
            json={
                "chat_id": target_chat,
                "text": text[:4096],
                "disable_web_page_preview": True,
            },
            timeout=timeout,
        )
        payload = response.json() if response.content else {}
        if response.status_code >= 400 or not payload.get("ok"):
            desc = payload.get("description") or f"HTTP {response.status_code}"
            return {"ok": False, "channel": "Telegram", "error": f"Telegram error: {desc}"}
        msg_id = (payload.get("result") or {}).get("message_id")
        return {"ok": True, "channel": "Telegram", "message_id": msg_id}
    except (requests.RequestException, ValueError) as exc:
        return {"ok": False, "channel": "Telegram", "error": f"Telegram network error ({type(exc).__name__})."}


def send_whatsapp_twilio(
    account_sid: str,
    auth_token: str,
    from_number: str,
    to_number: str,
    text: str,
    timeout: int = 15,
) -> dict[str, Any]:
    """Send a WhatsApp message via Twilio's WhatsApp REST API."""
    sid = (account_sid or "").strip()
    token = (auth_token or "").strip()
    from_wa = _normalize_twilio_whatsapp(from_number)
    to_wa = _normalize_twilio_whatsapp(to_number)
    if not sid or not token or not from_wa or not to_wa:
        return {
            "ok": False,
            "channel": "WhatsApp (Twilio)",
            "error": "Twilio Account SID, Auth Token, From number, and To number are required.",
        }

    url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json"
    try:
        response = requests.post(
            url,
            auth=(sid, token),
            data={"From": from_wa, "To": to_wa, "Body": text[:1600]},
            timeout=timeout,
        )
        payload = response.json() if response.content else {}
        if response.status_code >= 400:
            msg = payload.get("message") or f"HTTP {response.status_code}"
            return {"ok": False, "channel": "WhatsApp (Twilio)", "error": f"Twilio error: {msg}"}
        return {"ok": True, "channel": "WhatsApp (Twilio)", "message_id": payload.get("sid")}
    except (requests.RequestException, ValueError) as exc:
        return {"ok": False, "channel": "WhatsApp (Twilio)", "error": f"Twilio network error ({type(exc).__name__})."}


def send_whatsapp_meta(
    access_token: str,
    phone_number_id: str,
    to_number: str,
    text: str,
    timeout: int = 15,
) -> dict[str, Any]:
    """Send a WhatsApp text message via Meta WhatsApp Cloud API."""
    token = (access_token or "").strip()
    phone_id = (phone_number_id or "").strip()
    recipient = _normalize_meta_phone(to_number)
    if not token or not phone_id or not recipient:
        return {
            "ok": False,
            "channel": "WhatsApp (Meta Cloud)",
            "error": "Meta access token, phone number ID, and recipient number are required.",
        }

    url = f"https://graph.facebook.com/v21.0/{phone_id}/messages"
    try:
        response = requests.post(
            url,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
            json={
                "messaging_product": "whatsapp",
                "to": recipient,
                "type": "text",
                "text": {"preview_url": False, "body": text[:4096]},
            },
            timeout=timeout,
        )
        payload = response.json() if response.content else {}
        if response.status_code >= 400:
            err = (payload.get("error") or {}).get("message") or f"HTTP {response.status_code}"
            return {"ok": False, "channel": "WhatsApp (Meta Cloud)", "error": f"Meta WhatsApp error: {err}"}
        messages = payload.get("messages") or []
        msg_id = messages[0].get("id") if messages else None
        return {"ok": True, "channel": "WhatsApp (Meta Cloud)", "message_id": msg_id}
    except (requests.RequestException, ValueError) as exc:
        return {"ok": False, "channel": "WhatsApp (Meta Cloud)", "error": f"Meta network error ({type(exc).__name__})."}


def dispatch_alerts(
    text: str,
    config: dict[str, str],
    *,
    send_telegram: bool = True,
    send_whatsapp: bool = True,
) -> list[dict[str, Any]]:
    """Send a formatted alert/summary across enabled Telegram and WhatsApp channels."""
    results: list[dict[str, Any]] = []
    if send_telegram:
        results.append(
            send_telegram_message(
                config.get("telegram_bot_token", ""),
                config.get("telegram_chat_id", ""),
                text,
            )
        )
    if send_whatsapp:
        provider = (config.get("whatsapp_provider") or "Twilio").strip()
        if provider.lower().startswith("meta"):
            results.append(
                send_whatsapp_meta(
                    config.get("meta_access_token", ""),
                    config.get("meta_phone_number_id", ""),
                    config.get("whatsapp_to", ""),
                    text,
                )
            )
        else:
            results.append(
                send_whatsapp_twilio(
                    config.get("twilio_account_sid", ""),
                    config.get("twilio_auth_token", ""),
                    config.get("twilio_whatsapp_from", ""),
                    config.get("whatsapp_to", ""),
                    text,
                )
            )
    return results


def should_send_alert(
    alert_log: list[dict[str, Any]],
    ticker: str,
    action: str,
    cooldown_minutes: int = 30,
    current: datetime | None = None,
) -> bool:
    """Prevent duplicate alerts for the same ticker and action within cooldown_minutes."""
    now = current.astimezone(IST) if current else now_ist()
    cutoff = now - timedelta(minutes=max(1, int(cooldown_minutes)))
    for entry in alert_log:
        if entry.get("ticker") != ticker or entry.get("action") != action:
            continue
        ts_raw = entry.get("timestamp_iso")
        if not ts_raw:
            continue
        try:
            prev = datetime.fromisoformat(ts_raw)
            if prev.tzinfo is None:
                prev = prev.replace(tzinfo=IST)
            if prev >= cutoff:
                return False
        except ValueError:
            continue
    return True


def format_trade_alert(bundle: dict[str, Any], execution_status: str = "Signal Alert Only") -> str:
    """Format a concise multi-agent trade alert for Telegram and WhatsApp."""
    plan = bundle.get("strategist") or {}
    news = bundle.get("news") or {}
    tech = bundle.get("technical") or {}
    risk = bundle.get("risk") or {}
    momentum = bundle.get("momentum") or {}

    lines = [
        f"UNISYNC AI TRADE ALERT | {plan.get('action', 'HOLD')} {plan.get('exchange', 'NSE')}:{plan.get('tradingsymbol', bundle.get('ticker', ''))}",
        f"Time: {now_ist().strftime('%d %b %Y, %H:%M IST')}",
        f"Price: INR {bundle.get('live', 0):,.2f} ({bundle.get('pct', 0):+.2f}%)",
        f"Conviction: {plan.get('conviction', 0)}% | Risk Verdict: {risk.get('verdict', 'CAUTION')}",
        "",
        f"Order Plan ({plan.get('product', 'CNC')} / {plan.get('order_type', 'LIMIT')}):",
        f"- Qty: {risk.get('recommended_qty', 0)} sh | Entry: INR {plan.get('entry_price', 0):,.2f}",
        f"- Stop-Loss: INR {plan.get('stop_loss', 0):,.2f} | Target: INR {plan.get('target_price', 0):,.2f}",
        f"- Max Risk: INR {risk.get('actual_risk_inr', 0):,.2f} | R:R: {risk.get('reward_to_risk', 0):.2f}:1",
        "",
        f"1) News & Sentiment: {news.get('sentiment_label', 'Neutral')} ({news.get('sentiment_score', 0):+d})",
        f"   {news.get('summary', '')}",
        f"2) Momentum & Volume: {tech.get('bias', 'Neutral')} | Vol {momentum.get('volume_ratio', tech.get('vol_ratio', 1.0)):.2f}x | {momentum.get('breakout_signal', tech.get('rule_signal', ''))}",
        f"3) Execution Status: {execution_status}",
    ]
    if risk.get("warnings"):
        lines.append(f"Risk Notes: {'; '.join(risk['warnings'][:2])}")
    return "\n".join(lines)


def format_session_summary(
    *,
    session_phase: str,
    news_scans: list[dict[str, Any]],
    momentum_scans: list[dict[str, Any]],
    risk_candidates: list[dict[str, Any]],
    execution_log: list[dict[str, Any]],
) -> str:
    """Format a structured multi-agent session summary for Telegram and WhatsApp."""
    lines = [
        "UNISYNC MULTI-AGENT TRADING SUMMARY",
        f"Time: {now_ist().strftime('%d %b %Y, %H:%M IST')}",
        f"Session: {session_phase}",
        "",
        "1) News & Sentiment Leaders (08:30–15:30 IST):",
    ]
    if news_scans:
        for row in news_scans[:5]:
            lines.append(
                f"- {row.get('Ticker')}: {row.get('Sentiment')} ({row.get('Score', 0):+d}) — {row.get('Top Catalyst', '')[:90]}"
            )
    else:
        lines.append("- No news batch scan recorded yet.")

    lines.append("")
    lines.append("2) Live Momentum & Volume Scanner Top Movers:")
    if momentum_scans:
        for row in momentum_scans[:5]:
            lines.append(
                f"- {row.get('Ticker')}: INR {row.get('Price', 0):,.2f} ({row.get('Day %', 0):+.2f}%), "
                f"Vol {row.get('Vol Ratio', 1.0):.2f}x, Score {row.get('Momentum Score', 0)}/100 ({row.get('Breakout', '')})"
            )
    else:
        lines.append("- No momentum scan recorded yet.")

    lines.append("")
    lines.append("3) Risk & Execution Manager:")
    if risk_candidates:
        for cand in risk_candidates[:5]:
            lines.append(
                f"- {cand.get('Action')} {cand.get('Ticker')}: Qty {cand.get('Qty')} | "
                f"SL {cand.get('Stop-Loss')} | Tgt {cand.get('Target')} | {cand.get('Verdict')}"
            )
    else:
        lines.append("- No actionable risk-approved candidates in this scan.")

    lines.append("")
    lines.append(f"Orders Executed Today: {len(execution_log)}")
    for order in execution_log[:3]:
        lines.append(
            f"- [{order.get('Mode')}] {order.get('Side')} {order.get('Qty')} {order.get('Symbol')} "
            f"@ INR {order.get('Price', 0):,.2f} ({order.get('Status')})"
        )
    return "\n".join(lines)
