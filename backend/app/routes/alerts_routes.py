from flask import Blueprint, render_template, request
from math import ceil
from app.models import db, Alert  # your SQLAlchemy model

alerts_bp = Blueprint("alerts", __name__, url_prefix="/alerts")
PER_PAGE = 10

@alerts_bp.route("/", methods=["GET"])
def get_alerts():
    severity = request.args.get("severity")
    status = request.args.get("status")
    page = int(request.args.get("page", 1))

    # Build query
    query = Alert.query
    if severity:
        query = query.filter_by(severity=severity)
    if status:
        query = query.filter_by(status=status)

    total = query.count()
    pages = ceil(total / PER_PAGE)

    alerts_page = query.order_by(Alert.created_at.desc()) \
                       .offset((page - 1) * PER_PAGE) \
                       .limit(PER_PAGE) \
                       .all()

    start = (page - 1) * PER_PAGE + 1 if total > 0 else 0
    end = min(page * PER_PAGE, total)

    pagination = {
        "page": page,
        "per_page": PER_PAGE,
        "total": total,
        "pages": pages,
        "has_prev": page > 1,
        "has_next": page < pages,
        "prev_num": page - 1,
        "next_num": page + 1,
        "start": start,
        "end": end,
        "page_numbers": list(range(1, pages + 1))
    }

    # 🔥 Stats (example using DB counts)
    stats = {
        "critical_alerts": query.filter_by(severity="CRITICAL").count(),
        "high_alerts": query.filter_by(severity="HIGH").count(),
        "medium_alerts": query.filter_by(severity="MEDIUM").count(),
        "info_alerts": query.filter_by(severity="INFO").count(),
        "total_alerts": total,
        "critical_trend": 1,  # compute from DB if needed
        "high_trend": -2,
        "medium_trend": 0,
        "response_trend":0,
        "info_trend": 0
    }

    trend_labels = ["Mon", "Tue", "Wed", "Thu", "Fri"]
    trend_data = [2, 4, 6, 3, 5]  # replace with real DB data if needed

    return render_template(
        "alerts.html",
        alerts=alerts_page,
        stats=stats,
        trend_labels=trend_labels,
        trend_data=trend_data,
        pagination=pagination
    )


@alerts_bp.route("/acknowledge", methods=["POST"])
def acknowledge_alert_api():
    data = request.get_json()
    alert_id = data.get("alert_id")

    if not alert_id:
        return jsonify(success=False, error="Missing alert_id"), 400

    # TODO: update DB
    return jsonify(success=True)

@alerts_bp.route("/resolve", methods=["POST"])
def resolve_alert_api():
    data = request.get_json()
    alert_id = data.get("alert_id")

    if not alert_id:
        return jsonify(success=False, error="Missing alert_id"), 400

    return jsonify(success=True)


@alerts_bp.route("/details", methods=["GET"])
def get_alert_details_api():
    alert_id = request.args.get("alert_id")

    if not alert_id:
        return jsonify(success=False, error="Missing alert_id"), 400

    alert = {
        "id": alert_id,
        "title": "High CPU Usage",
        "description": "CPU usage exceeded 90% for more than 15 minutes",
        "severity": "CRITICAL",
        "status": "ACTIVE",
        "resource_name": "web-server-01",
        "resource_type": "VM",
        "resource_ip": "10.0.0.5",
        "created_at": datetime.utcnow().isoformat(),
        "updated_at": datetime.utcnow().isoformat(),
        "history": [
            {"timestamp": datetime.utcnow().isoformat(), "message": "Alert created", "user": "System"}
        ],
        "notes": []
    }

    return jsonify(success=True, alert=alert)




@alerts_bp.route("/create", methods=["POST"])
def create_alert_api():
    data = request.get_json()

    if not data.get("title"):
        return jsonify(success=False, error="Title is required"), 400

    return jsonify(success=True)

@alerts_bp.route("/bulk/resolve", methods=["POST"])
def bulk_resolve_api():
    data = request.get_json()
    alert_ids = data.get("alert_ids", [])

    return jsonify(success=True, count=len(alert_ids))


@alerts_bp.route("/bulk/acknowledge", methods=["POST"])
def bulk_acknowledge_api():
    data = request.get_json()
    alert_ids = data.get("alert_ids", [])

    return jsonify(success=True, count=len(alert_ids))


@alerts_bp.route("/export", methods=["GET"])
def export_alerts_api():
    # later: CSV / JSON
    return jsonify(success=True, message="Export started")



