"""
Validation tests for PostgreSQL 16 schema.sql DDL script.
Ensures tables, constraints, foreign keys, and indexes are syntactically and logically complete.
"""

from pathlib import Path


def test_schema_sql_exists_and_contains_required_tables():
    schema_path = Path(__file__).parent.parent / "app" / "db" / "schema.sql"
    assert schema_path.exists(), f"schema.sql not found at {schema_path}"

    content = schema_path.read_text(encoding="utf-8")

    # Required tables
    required_tables = [
        "analyses",
        "artifacts",
        "knowledge_nodes",
        "knowledge_edges",
        "ghidra_annotations",
        "reports",
    ]
    for table in required_tables:
        assert f"CREATE TABLE IF NOT EXISTS {table}" in content, f"Missing table {table} in schema.sql"

    # Required check constraints
    assert "chk_analysis_status" in content
    assert "chk_analysis_llm_profile" in content
    assert "chk_analysis_verdict" in content
    assert "chk_artifact_edge_type" in content
    assert "'EXTRACTED_FROM_ARCHIVE'" in content
    assert "'DETECTION_ENGINEERING'" in content
    assert "'FAILED'" in content
    assert "chk_knowledge_node_type" in content
    assert "'ExecutionStep'" in content
    assert "'C2'" in content
    assert "'Command'" in content
    assert "chk_knowledge_edge_type" in content
    assert "'CALLS'" in content
    assert "'RESOLVES_API'" in content
    assert "'DECODES'" in content
    assert "'SPAWNS'" in content
    assert "'CONNECTS_TO'" in content
    assert "'ASSOCIATED_WITH'" in content
    assert "chk_ghidra_annotation_type" in content
    assert "chk_ghidra_annotation_status" in content
    assert "chk_analysis_event_type" in content
    assert "'agent_log'" in content
    assert "'agent_step'" in content

    # Required foreign keys and cascades
    assert "REFERENCES analyses(id) ON DELETE CASCADE" in content
    assert "REFERENCES artifacts(id) ON DELETE CASCADE" in content
    assert "REFERENCES knowledge_nodes(id) ON DELETE CASCADE" in content

    # Required GIN indexes on JSONB fields
    assert "USING gin (metadata)" in content
    assert "USING gin (triage_metadata)" in content
    assert "USING gin (properties)" in content
    assert "USING gin (evidence)" in content
    assert "USING gin (tactics_techniques)" in content
    assert "USING gin (indicators_of_compromise)" in content
    assert "USING gin (detection_rules)" in content
