from flask import Blueprint, render_template, request, jsonify
from database.repositories import get_dashboard_metrics, get_security_entity_context
from modules.chatbot.explainer import (
    answer_query,
    extract_security_entity,
    is_live_status_query,
)

chatbot_bp = Blueprint("chatbot", __name__)

@chatbot_bp.route("/chatbot")
def chatbot_page():
    return render_template("chatbot.html")

@chatbot_bp.route("/api/chatbot/ask", methods=["POST"])
def api_chatbot_ask():
    data = request.get_json(silent=True) or {}
    query = data.get("query", "").strip()
    if not query:
        query = request.form.get("query", "").strip()

    entity = extract_security_entity(query)
    entity_context = get_security_entity_context(*entity) if entity else None
    live_metrics = (
        get_dashboard_metrics()
        if entity is None and is_live_status_query(query)
        else None
    )
    response = answer_query(
        query,
        live_metrics=live_metrics,
        entity_context=entity_context,
    )
    return jsonify(response)
