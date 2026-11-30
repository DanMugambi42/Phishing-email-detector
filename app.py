
from flask import Flask, render_template, request, make_response
from detector import analyze_email
from datetime import datetime
import io
import csv

app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 100 * 1024

@app.route("/", methods=["GET", "POST"])
def home():
    result = None
    email = ""

    if request.method == "POST":
        email = request.form.get("email", "").strip()

        if email:
            result = analyze_email(email)

    return render_template(
        "index.html",
        result=result,
        email=email
    )


@app.route("/report", methods=["POST"])
def download_report():
    email = request.form.get("email", "").strip()

    if not email:
        return "No email content provided.", 400

    result = analyze_email(email)

    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow(["PHISHGUARD - INCIDENT REPORT"])
    writer.writerow(["Generated", datetime.now().strftime("%Y-%m-%d %H:%M:%S")])
    writer.writerow([])
    writer.writerow(["Risk Level", result["risk"]])
    writer.writerow(["Risk Score", f'{result["score"]}/100'])
    writer.writerow([])
    writer.writerow(["Detection Findings"])

    for finding in result["findings"]:
        writer.writerow([finding])

    writer.writerow([])
    writer.writerow(["Security Recommendations"])

    for recommendation in result["recommendations"]:
        writer.writerow([recommendation])

    response = make_response("\ufeff" + output.getvalue())
    response.headers["Content-Disposition"] = (
        "attachment; filename=phishguard_incident_report.csv"
    )
    response.headers["Content-Type"] = "text/csv; charset=utf-8"

    return response


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
