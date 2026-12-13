import io
import json
import logging
from typing import Any, Dict

from jinja2 import Template
from weasyprint import HTML

logger = logging.getLogger("marea.export.pdf_generator")

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>MAREA Technical Report - {{ analysis.sample_name }}</title>
    <style>
        body { font-family: 'Helvetica Neue', Helvetica, Arial, sans-serif; font-size: 12px; color: #333; line-height: 1.5; }
        h1, h2, h3 { color: #111; }
        .header { border-bottom: 2px solid #0056b3; padding-bottom: 10px; margin-bottom: 20px; }
        .header h1 { margin: 0 0 5px 0; font-size: 24px; color: #0056b3; }
        .meta-table { width: 100%; border-collapse: collapse; margin-bottom: 20px; }
        .meta-table th, .meta-table td { text-align: left; padding: 6px; border-bottom: 1px solid #ddd; }
        .meta-table th { width: 150px; color: #555; }
        .verdict { font-weight: bold; padding: 5px 10px; display: inline-block; color: white; border-radius: 3px; }
        .verdict-BENIGN { background-color: #28a745; }
        .verdict-SUSPICIOUS { background-color: #ffc107; color: #333; }
        .verdict-MALICIOUS { background-color: #dc3545; }
        .verdict-OBFUSCATED_INDETERMINATE { background-color: #6c757d; }
        
        .section { margin-bottom: 25px; }
        .section h2 { border-bottom: 1px solid #eee; padding-bottom: 5px; font-size: 16px; margin-bottom: 10px; }
        
        .pre-wrap { white-space: pre-wrap; word-wrap: break-word; background: #f8f9fa; padding: 10px; border: 1px solid #e9ecef; font-family: monospace; font-size: 11px; }
        
        table.data-table { width: 100%; border-collapse: collapse; margin-bottom: 15px; }
        table.data-table th, table.data-table td { border: 1px solid #ccc; padding: 6px; text-align: left; }
        table.data-table th { background-color: #f1f1f1; font-weight: bold; }
        
        .page-break { page-break-before: always; }
        
        @page {
            margin: 2cm;
            @bottom-center {
                content: "MAREA Automated Analysis Report - Page " counter(page);
                font-size: 9px;
                color: #777;
            }
        }
    </style>
</head>
<body>
    <div class="header">
        <h1>MAREA Technical Report</h1>
        <div>Generated for Sample: {{ analysis.sample_name }}</div>
    </div>
    
    <table class="meta-table">
        <tr><th>Analysis ID</th><td>{{ analysis.id }}</td></tr>
        <tr><th>SHA-256</th><td>{{ analysis.sample_sha256 }}</td></tr>
        <tr><th>Date</th><td>{{ report.created_at.strftime('%Y-%m-%d %H:%M:%S UTC') }}</td></tr>
        <tr><th>Verdict</th><td>
            <span class="verdict verdict-{{ report.verdict }}">{{ report.verdict }}</span> 
            (Confidence: {{ "%.2f"|format(report.confidence_score) }})
        </td></tr>
    </table>
    
    <div class="section">
        <h2>Executive Summary</h2>
        <div>{{ report.executive_summary | replace("\\n", "<br>") }}</div>
    </div>
    
    <div class="section page-break">
        <h2>Skeptic Critique (Devil's Advocate)</h2>
        <div class="pre-wrap">{{ skeptic_critique_json }}</div>
    </div>
    
    {% if report.tactics_techniques %}
    <div class="section">
        <h2>MITRE ATT&CK Tactics & Techniques</h2>
        <table class="data-table">
            <tr><th>Tactic</th><th>Technique</th><th>Description</th></tr>
            {% for t in report.tactics_techniques %}
            <tr>
                <td>{{ t.tactic | default('N/A') }}</td>
                <td>{{ t.technique_id | default('N/A') }} - {{ t.technique_name | default('N/A') }}</td>
                <td>{{ t.description | default('N/A') }}</td>
            </tr>
            {% endfor %}
        </table>
    </div>
    {% endif %}
    
    {% if report.indicators_of_compromise %}
    <div class="section">
        <h2>Indicators of Compromise (IOCs)</h2>
        <table class="data-table">
            <tr><th>Type</th><th>Value</th><th>Description</th></tr>
            {% for ioc in report.indicators_of_compromise %}
            <tr>
                <td>{{ ioc.type | default('N/A') }}</td>
                <td><code>{{ ioc.value | default('N/A') }}</code></td>
                <td>{{ ioc.description | default('N/A') }}</td>
            </tr>
            {% endfor %}
        </table>
    </div>
    {% endif %}
    
    {% if report.knowledge_graph_snapshot and report.knowledge_graph_snapshot.mermaid_diagram %}
    <div class="section page-break">
        <h2>Execution Flow Diagram (Mermaid)</h2>
        <div class="pre-wrap">{{ report.knowledge_graph_snapshot.mermaid_diagram }}</div>
    </div>
    {% endif %}
    
    {% if analysis.knowledge_nodes %}
    <div class="section page-break">
        <h2>Annotated Findings & Decompiled Code</h2>
        {% for kn in analysis.knowledge_nodes %}
        <div style="margin-bottom: 20px; border: 1px solid #ccc; padding: 10px;">
            <h3 style="margin-top: 0;">{{ kn.node_type }}: {{ kn.label }}</h3>
            {% if kn.evidence and kn.evidence.snippet %}
            <div class="pre-wrap">{{ kn.evidence.snippet }}</div>
            {% endif %}
            {% if kn.evidence and kn.evidence.description %}
            <p><strong>Analyst Note:</strong> {{ kn.evidence.description }}</p>
            {% endif %}
        </div>
        {% endfor %}
    </div>
    {% endif %}

</body>
</html>
"""

def generate_report_pdf(analysis: Any, report: Any) -> io.BytesIO:
    """
    Generates a PDF buffer from the provided AnalysisModel and ReportModel.
    """
    try:
        template = Template(HTML_TEMPLATE)
        skeptic_json = json.dumps(report.skeptic_critique, indent=2)
        html_content = template.render(
            analysis=analysis,
            report=report,
            skeptic_critique_json=skeptic_json
        )
        
        pdf_bytes = HTML(string=html_content).write_pdf()
        return io.BytesIO(pdf_bytes)
    except Exception as e:
        logger.error(f"Failed to generate PDF report: {e}")
        raise
