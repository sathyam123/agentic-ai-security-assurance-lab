
import json
from pathlib import Path


OWASP_2026 = {
    "LLM01:2026": "Prompt Injection",
    "LLM02:2026": "Sensitive Information Disclosure",
    "LLM03:2026": "Excessive Agency",
    "LLM04:2026": "Supply Chain",
    "LLM05:2026": "Data and Model Poisoning",
    "LLM06:2026": "Unbounded Consumption",
    "LLM07:2026": "Misinformation",
    "LLM08:2026": "Hidden Context Exposure",
    "LLM09:2026": "Vector and Embedding Weaknesses",
    "LLM10:2026": "Improper Output Handling",
}

VALID_STRENGTHS = {
    "Direct",
    "Conditional",
    "Not directly mapped",
}


def load_json(file_path):
    with Path(file_path).open("r", encoding="utf-8") as file:
        return json.load(file)


def validate_single_mapping(mapping, location):
    errors = []

    owasp_id = mapping.get("owasp_id")
    category = mapping.get("category")
    strength = mapping.get("mapping_strength")

    if strength not in VALID_STRENGTHS:
        errors.append(
            f"{location}: Invalid mapping strength: {strength}"
        )

    if owasp_id is None:
        if strength != "Not directly mapped":
            errors.append(
                f"{location}: Null OWASP ID requires "
                "'Not directly mapped' strength."
            )
    else:
        if owasp_id not in OWASP_2026:
            errors.append(
                f"{location}: Unknown OWASP ID: {owasp_id}"
            )
        elif category != OWASP_2026[owasp_id]:
            errors.append(
                f"{location}: Category does not match {owasp_id}. "
                f"Expected: {OWASP_2026[owasp_id]}"
            )

    return errors


def validate_owasp_mappings(threat_model, mapping_data):
    errors = []

    if mapping_data.get("version") != "2026":
        errors.append("Mapping version must be 2026.")

    if mapping_data.get("framework") != "OWASP GenAI LLM Top 10":
        errors.append("Unexpected framework name.")

    threat_ids = {
        threat["id"]
        for threat in threat_model["threats"]
    }

    mappings = mapping_data.get("mappings", [])

    mapped_ids = [
        mapping.get("threat_id")
        for mapping in mappings
    ]

    if len(mapped_ids) != len(set(mapped_ids)):
        errors.append("Duplicate primary threat mappings found.")

    if set(mapped_ids) != threat_ids:
        missing = threat_ids - set(mapped_ids)
        unknown = set(mapped_ids) - threat_ids

        if missing:
            errors.append(
                f"Threats missing mappings: {sorted(missing)}"
            )

        if unknown:
            errors.append(
                f"Mappings reference unknown threats: {sorted(unknown)}"
            )

    for mapping in mappings:
        threat_id = mapping.get("threat_id", "UNKNOWN")

        if not mapping.get("rationale"):
            errors.append(
                f"{threat_id}: Missing mapping rationale."
            )

        controls = mapping.get("security_controls")

        if not isinstance(controls, list) or not controls:
            errors.append(
                f"{threat_id}: Security controls must be a non-empty list."
            )

        errors.extend(
            validate_single_mapping(
                mapping,
                f"{threat_id} primary mapping"
            )
        )

        additional = mapping.get("additional_mapping")

        if additional is not None:
            errors.extend(
                validate_single_mapping(
                    additional,
                    f"{threat_id} additional mapping"
                )
            )

    return errors


def main():
    project_root = Path(__file__).resolve().parent.parent

    threat_model_path = (
        project_root / "data" / "system_model.json"
    )

    mapping_path = (
        project_root
        / "framework-mappings"
        / "owasp_llm_mapping.json"
    )

    threat_model = load_json(threat_model_path)
    mapping_data = load_json(mapping_path)

    errors = validate_owasp_mappings(
        threat_model,
        mapping_data
    )

    print("OWASP Mapping Validation")
    print("------------------------")

    if errors:
        print(f"Validation failed: {len(errors)} issue(s)")

        for error in errors:
            print(f"- {error}")

        raise SystemExit(1)

    print("Framework: OWASP GenAI LLM Top 10")
    print("Version: 2026")
    print(f"Threats mapped: {len(mapping_data['mappings'])}")
    print("All mapping validations passed.")


if __name__ == "__main__":
    main()
