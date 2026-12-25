import json

import pytest

from src.capec_parser import parse_capec_xml


def test_parse_capec_xml_namespace_and_fields(tmp_path):
    xml_path = tmp_path / "capec.xml"
    xml_path.write_text(
        """<Attack_Pattern_Catalog xmlns="http://capec.mitre.org/capec-3">
        <Attack_Pattern ID="1" Name="Sample" Status="Stable">
          <Description>A detailed description.</Description>
          <Mitigations><Mitigation>Validate input.</Mitigation></Mitigations>
          <Related_Weaknesses><Related_Weakness CWE_ID="79"/></Related_Weaknesses>
        </Attack_Pattern>
        <Attack_Pattern ID="2" Name="Old" Status="Deprecated">
          <Description>Do not load.</Description>
        </Attack_Pattern>
        </Attack_Pattern_Catalog>""",
        encoding="utf-8",
    )
    patterns = parse_capec_xml(xml_path)
    assert len(patterns) == 1
    assert patterns[0]["capec_id"] == "CAPEC-1"
    assert json.loads(patterns[0]["related_cwes"]) == ["CWE-79"]
    assert patterns[0]["mitigations"] == "Validate input."


def test_parse_capec_xml_handles_missing_optional_tags(tmp_path):
    xml_path = tmp_path / "minimal.xml"
    xml_path.write_text(
        '<Attack_Pattern_Catalog><Attack_Pattern ID="3" Name="Minimal" /></Attack_Pattern_Catalog>',
        encoding="utf-8",
    )
    pattern = parse_capec_xml(xml_path)[0]
    assert pattern["capec_id"] == "CAPEC-3"
    assert pattern["description"] == ""
    assert pattern["related_cwes"] == "[]"


def test_parse_capec_xml_accepts_remediation_alias(tmp_path):
    xml_path = tmp_path / "remediation.xml"
    xml_path.write_text(
        """<Attack_Pattern_Catalog>
        <Attack_Pattern ID="4" Name="Remediation example">
          <Description>Example.</Description>
          <Remediation>Apply strict validation.</Remediation>
        </Attack_Pattern>
        </Attack_Pattern_Catalog>""",
        encoding="utf-8",
    )
    pattern = parse_capec_xml(xml_path)[0]
    assert pattern["mitigations"] == "Apply strict validation."


def test_parse_capec_xml_rejects_missing_identity(tmp_path):
    xml_path = tmp_path / "invalid.xml"
    xml_path.write_text(
        "<Attack_Pattern_Catalog><Attack_Pattern><Name /></Attack_Pattern></Attack_Pattern_Catalog>",
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        parse_capec_xml(xml_path)
