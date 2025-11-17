from weasyprint import HTML
from jinja2 import Template
import os

def generate_report(case_name: str, results: dict):
    """
    case_name: string
    results: dict {guard_ip: combined_score}
    """
    template = """
    <html>
    <head>
        <style>
            body { font-family: Arial, sans-serif; padding: 20px; }
            h1 { color: #333333; }
            h2 { margin-top: 20px; }
            li { margin-bottom: 5px; }
        </style>
    </head>
    <body>
        <h1>TOR Unveil – Forensic Report</h1>
        <h3>Case: {{ case_name }}</h3>

        <h2>Probable Entry (Guard) Nodes</h2>
        <ul>
        {% for ip, score in results.items() %}
            <li><b>{{ ip }}</b> – combined score: {{ score }}</li>
        {% endfor %}
        </ul>

        <p><i>Note: Scores are relative confidence values based on bandwidth, flags, and time correlation.</i></p>
    </body>
    </html>
    """

    html_str = Template(template).render(case_name=case_name, results=results)

    os.makedirs("reports", exist_ok=True)
    html_path = "reports/output_report.html"
    pdf_path = "reports/output_report.pdf"

    with open(html_path, "w") as f:
        f.write(html_str)

    HTML(string=html_str).write_pdf(pdf_path)

    return html_path, pdf_path
