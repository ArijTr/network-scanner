import os
from jinja2 import Environment, FileSystemLoader


def generate_report(scan_data: dict, output: str = "report.html") -> None:
    templates_dir = os.path.join(os.path.dirname(__file__), "templates")
    env = Environment(
        loader=FileSystemLoader(templates_dir),
        autoescape=True
    )
    template = env.get_template("report.html")
    html_content = template.render(scan=scan_data)
    with open(output, "w", encoding="utf-8") as f:
        f.write(html_content)
    print(f"   📄 Rapport écrit dans : {output}")
