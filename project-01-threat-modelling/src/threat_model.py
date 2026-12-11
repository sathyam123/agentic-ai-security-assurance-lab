
import argparse
import json
from pathlib import Path


VALID_STRIDE = {
    "Spoofing",
    "Tampering",
    "Repudiation",
    "Information Disclosure",
    "Denial of Service",
    "Elevation of Privilege",
}


def load_system_model(file_path):
    path = Path(file_path)

    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def calculate_risk(likelihood, impact):
    if not isinstance(likelihood, int) or isinstance(likelihood, bool):
        raise ValueError("Likelihood must be an integer.")

    if not isinstance(impact, int) or isinstance(impact, bool):
        raise ValueError("Impact must be an integer.")

    if not 1 <= likelihood <= 5:
        raise ValueError("Likelihood must be between 1 and 5.")

    if not 1 <= impact <= 5:
        raise ValueError("Impact must be between 1 and 5.")

    score = likelihood * impact

    if score <= 4:
        severity = "Low"
    elif score <= 9:
        severity = "Medium"
    elif score <= 16:
        severity = "High"
    else:
        severity = "Critical"

    return score, severity


def validate_threats(model):
    components = {
        component["id"]
        for component in model["components"]
    }

    assets = {
        asset["id"]
        for asset in model["assets"]
    }

    required_fields = {
        "id",
        "title",
        "stride_category",
        "component_id",
        "asset_id",
        "likelihood",
        "impact",
        "status",
        "description",
        "mitigation",
    }

    for threat in model["threats"]:
        missing_fields = required_fields - threat.keys()

        if missing_fields:
            raise ValueError(
                f"{threat.get('id', 'Unknown threat')} "
                f"missing fields: {missing_fields}"
            )

        if threat["stride_category"] not in VALID_STRIDE:
            raise ValueError(
                f"Invalid STRIDE category: "
                f"{threat['stride_category']}"
            )

        if threat["component_id"] not in components:
            raise ValueError(
                f"Unknown component: {threat['component_id']}"
            )

        if threat["asset_id"] not in assets:
            raise ValueError(
                f"Unknown asset: {threat['asset_id']}"
            )

        calculate_risk(
            threat["likelihood"],
            threat["impact"]
        )

    return True


def generate_report(model):
    lines = [
        "# Threat Modelling Report",
        "",
        f"**Project:** {model['project']}",
        f"**Version:** {model.get('version', 'N/A')}",
        "",
        "## Threat Assessment",
        "",
    ]

    severity_counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
    }

    for threat in model["threats"]:
        score, severity = calculate_risk(
            threat["likelihood"],
            threat["impact"]
        )

        severity_counts[severity] += 1

        lines.extend([
            f"### {threat['id']}: {threat['title']}",
            "",
            f"- **STRIDE:** {threat['stride_category']}",
            f"- **Component:** {threat['component_id']}",
            f"- **Asset:** {threat['asset_id']}",
            f"- **Risk score:** {score}/25",
            f"- **Severity:** {severity}",
            f"- **Status:** {threat['status']}",
            f"- **Description:** {threat['description']}",
            f"- **Mitigation:** {threat['mitigation']}",
            "",
        ])

    lines.extend([
        "## Risk Summary",
        "",
    ])

    for severity, count in severity_counts.items():
        lines.append(f"- **{severity}:** {count}")

    lines.extend([
        "",
        "> Risk scores are illustrative likelihood × impact values, "
        "not CVSS scores.",
        "",
    ])

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Enterprise Agentic AI Threat Modelling"
    )

    parser.add_argument(
        "--input",
        default="data/system_model.json"
    )

    parser.add_argument(
        "--output",
        default="reports/threat_assessment.md"
    )

    args = parser.parse_args()

    model = load_system_model(args.input)

    validate_threats(model)

    report = generate_report(model)

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(report, encoding="utf-8")

    print("Threat Modelling Completed")
    print("--------------------------")
    print(f"Project: {model['project']}")
    print(f"Threats analysed: {len(model['threats'])}")
    print(f"Report generated: {output_path}")


if __name__ == "__main__":
    main()
