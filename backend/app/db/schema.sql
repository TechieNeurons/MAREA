-- ==============================================================================
-- MAREA (Malware Analysis & Reverse Engineering Agent)
-- PostgreSQL 16 Dual-Graph Schema DDL
-- ==============================================================================

-- Enable UUID extension
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ------------------------------------------------------------------------------
-- 1. Table: analyses
-- Master tracking record for each malware analysis session
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS analyses (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    status VARCHAR(32) NOT NULL DEFAULT 'PENDING_TRIAGE',
    llm_profile VARCHAR(32) NOT NULL DEFAULT 'local',
    verdict VARCHAR(32) NOT NULL DEFAULT 'PENDING',
    confidence_score NUMERIC(5, 4),
    sample_name VARCHAR(255) NOT NULL,
    sample_sha256 CHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT chk_analysis_status CHECK (
        status IN ('PENDING_TRIAGE', 'TRIAGING', 'READY_FOR_AGENTS', 'ANALYZING', 'VERIFYING', 'REPORTING', 'DETECTION_ENGINEERING', 'COMPLETED', 'FAILED')
    ),
    CONSTRAINT chk_analysis_llm_profile CHECK (
        llm_profile IN ('local', 'claude', 'gemini')
    ),
    CONSTRAINT chk_analysis_verdict CHECK (
        verdict IN ('PENDING', 'BENIGN', 'SUSPICIOUS', 'MALICIOUS', 'OBFUSCATED_INDETERMINATE')
    ),
    CONSTRAINT chk_analysis_confidence CHECK (
        confidence_score IS NULL OR (confidence_score >= 0.0 AND confidence_score <= 1.0)
    )
);

CREATE INDEX IF NOT EXISTS idx_analyses_status ON analyses (status);
CREATE INDEX IF NOT EXISTS idx_analyses_sha256 ON analyses (sample_sha256);
CREATE INDEX IF NOT EXISTS idx_analyses_created_at ON analyses (created_at DESC);

-- ------------------------------------------------------------------------------
-- 2. Table: artifacts (Artifact Graph Nodes & Lineage Edges)
-- Tracks file and extracted payload provenance (root sample -> macro/resource/payload)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS artifacts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    analysis_id UUID NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    artifact_index INT NOT NULL DEFAULT 0,
    parent_artifact_id UUID REFERENCES artifacts(id) ON DELETE SET NULL,
    edge_type VARCHAR(64) NOT NULL DEFAULT 'ROOT',
    sha256 CHAR(64) NOT NULL,
    md5 CHAR(32) NOT NULL,
    size_bytes BIGINT NOT NULL,
    mime_type VARCHAR(128),
    file_type VARCHAR(255),
    storage_path TEXT NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    triage_metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT chk_artifact_edge_type CHECK (
        edge_type IN (
            'ROOT',
            'CONTAINS_MACRO',
            'DECODED_BY_SCRIPT',
            'EXTRACTED_PE',
            'EXTRACTED_RESOURCE',
            'SHELLCODE_CARVED',
            'UNPACKED_PAYLOAD',
            'EXTRACTED_FROM_ARCHIVE'
        )
    ),
    CONSTRAINT uq_analysis_artifact_sha UNIQUE (analysis_id, sha256)
);

CREATE INDEX IF NOT EXISTS idx_artifacts_analysis_id ON artifacts (analysis_id);
CREATE INDEX IF NOT EXISTS idx_artifacts_parent_id ON artifacts (parent_artifact_id);
CREATE INDEX IF NOT EXISTS idx_artifacts_sha256 ON artifacts (sha256);
CREATE INDEX IF NOT EXISTS idx_artifacts_edge_type ON artifacts (edge_type);
CREATE INDEX IF NOT EXISTS idx_artifacts_metadata_gin ON artifacts USING gin (metadata);
CREATE INDEX IF NOT EXISTS idx_artifacts_triage_metadata_gin ON artifacts USING gin (triage_metadata);

-- ------------------------------------------------------------------------------
-- 3. Table: knowledge_nodes (Knowledge Graph Nodes)
-- Entities extracted during disassembly/decompilation/static analysis
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS knowledge_nodes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    analysis_id UUID NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    node_type VARCHAR(64) NOT NULL,
    label VARCHAR(255) NOT NULL,
    properties JSONB NOT NULL DEFAULT '{}'::jsonb,
    evidence JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT chk_knowledge_node_type CHECK (
        node_type IN (
            'ExecutionStep',
            'Function',
            'GlobalVariable',
            'Capability',
            'CryptoRoutine',
            'AntiAnalysis',
            'C2',
            'Command',
            'IOC'
        )
    )
);

CREATE INDEX IF NOT EXISTS idx_knowledge_nodes_analysis_id ON knowledge_nodes (analysis_id);
CREATE INDEX IF NOT EXISTS idx_knowledge_nodes_node_type ON knowledge_nodes (node_type);
CREATE INDEX IF NOT EXISTS idx_knowledge_nodes_label ON knowledge_nodes (label);
CREATE INDEX IF NOT EXISTS idx_knowledge_nodes_properties_gin ON knowledge_nodes USING gin (properties);
CREATE INDEX IF NOT EXISTS idx_knowledge_nodes_evidence_gin ON knowledge_nodes USING gin (evidence);

-- ------------------------------------------------------------------------------
-- 4. Table: knowledge_edges (Knowledge Graph Edges)
-- Relationships between knowledge entities
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS knowledge_edges (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    analysis_id UUID NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    source_node_id UUID NOT NULL REFERENCES knowledge_nodes(id) ON DELETE CASCADE,
    target_node_id UUID NOT NULL REFERENCES knowledge_nodes(id) ON DELETE CASCADE,
    edge_type VARCHAR(64) NOT NULL,
    properties JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT chk_knowledge_edge_type CHECK (
        edge_type IN (
            'CALLS',
            'RESOLVES_API',
            'DECRYPTS',
            'DECODES',
            'SPAWNS',
            'EXECUTES_CMD',
            'CONNECTS_TO',
            'PERSISTS_VIA',
            'DELETES_SELF',
            'QUERIES_ENV',
            'STORES_HANDLE',
            'IMPLEMENTS_TECHNIQUE',
            'ASSOCIATED_WITH',
            'DROPS',
            'INJECTS_INTO',
            'PRECEDES',
            'TRIGGERS'
        )
    ),
    CONSTRAINT uq_knowledge_edge UNIQUE (analysis_id, source_node_id, target_node_id, edge_type)
);

CREATE INDEX IF NOT EXISTS idx_knowledge_edges_analysis_id ON knowledge_edges (analysis_id);
CREATE INDEX IF NOT EXISTS idx_knowledge_edges_source ON knowledge_edges (source_node_id);
CREATE INDEX IF NOT EXISTS idx_knowledge_edges_target ON knowledge_edges (target_node_id);
CREATE INDEX IF NOT EXISTS idx_knowledge_edges_edge_type ON knowledge_edges (edge_type);

-- ------------------------------------------------------------------------------
-- 5. Table: ghidra_annotations
-- Tracks mutations/annotations performed or queued on Ghidra project
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ghidra_annotations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    analysis_id UUID NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    artifact_id UUID NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
    annotation_type VARCHAR(64) NOT NULL,
    address VARCHAR(64) NOT NULL,
    target_name VARCHAR(255),
    target_type VARCHAR(255),
    comment_text TEXT,
    status VARCHAR(32) NOT NULL DEFAULT 'PROPOSED',
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT chk_ghidra_annotation_type CHECK (
        annotation_type IN (
            'RENAME_FUNCTION',
            'RENAME_GLOBAL',
            'RETYPE_POINTER',
            'PLATE_COMMENT',
            'EOL_COMMENT'
        )
    ),
    CONSTRAINT chk_ghidra_annotation_status CHECK (
        status IN ('PROPOSED', 'APPLIED', 'FAILED')
    )
);

CREATE INDEX IF NOT EXISTS idx_ghidra_annotations_analysis_id ON ghidra_annotations (analysis_id);
CREATE INDEX IF NOT EXISTS idx_ghidra_annotations_artifact_id ON ghidra_annotations (artifact_id);
CREATE INDEX IF NOT EXISTS idx_ghidra_annotations_address ON ghidra_annotations (address);
CREATE INDEX IF NOT EXISTS idx_ghidra_annotations_status ON ghidra_annotations (status);

-- ------------------------------------------------------------------------------
-- 6. Table: reports
-- Comprehensive analysis synthesis with skeptic critique and graph snapshots
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    analysis_id UUID NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    verdict VARCHAR(32) NOT NULL,
    confidence_score NUMERIC(5, 4) NOT NULL,
    summary TEXT NOT NULL,
    executive_summary TEXT NOT NULL,
    tactics_techniques JSONB NOT NULL DEFAULT '[]'::jsonb,
    indicators_of_compromise JSONB NOT NULL DEFAULT '[]'::jsonb,
    detection_rules JSONB NOT NULL DEFAULT '{}'::jsonb,
    skeptic_critique JSONB NOT NULL DEFAULT '{}'::jsonb,
    artifact_graph_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
    knowledge_graph_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
    gzf_export_path TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT uq_report_analysis UNIQUE (analysis_id),
    CONSTRAINT chk_report_verdict CHECK (
        verdict IN ('BENIGN', 'SUSPICIOUS', 'MALICIOUS', 'OBFUSCATED_INDETERMINATE')
    ),
    CONSTRAINT chk_report_confidence CHECK (
        confidence_score >= 0.0 AND confidence_score <= 1.0
    )
);

CREATE INDEX IF NOT EXISTS idx_reports_analysis_id ON reports (analysis_id);
CREATE INDEX IF NOT EXISTS idx_reports_verdict ON reports (verdict);
CREATE INDEX IF NOT EXISTS idx_reports_tactics_gin ON reports USING gin (tactics_techniques);
CREATE INDEX IF NOT EXISTS idx_reports_ioc_gin ON reports USING gin (indicators_of_compromise);
CREATE INDEX IF NOT EXISTS idx_reports_detection_rules_gin ON reports USING gin (detection_rules);

-- ------------------------------------------------------------------------------
-- 7. Table: analysis_events
-- Persistent agent execution trace / audit history
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS analysis_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    analysis_id UUID NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    seq INT NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    agent VARCHAR(64) NOT NULL DEFAULT '',
    message TEXT NOT NULL DEFAULT '',
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT chk_analysis_event_type CHECK (
        event_type IN ('status_change', 'agent_step', 'agent_output', 'agent_log', 'tool_call', 'tool_result', 'error')
    )
);

CREATE INDEX IF NOT EXISTS idx_analysis_events_analysis_seq ON analysis_events (analysis_id, seq ASC);
CREATE INDEX IF NOT EXISTS idx_analysis_events_event_type ON analysis_events (event_type);

-- ------------------------------------------------------------------------------
-- 8. Table: decompiled_functions
-- Decompiled, AI-annotated, and commented functions for reverse-engineering breakdown
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS decompiled_functions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    analysis_id UUID NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    artifact_id UUID NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
    address VARCHAR(64) NOT NULL,
    original_name VARCHAR(255) NOT NULL,
    ai_name VARCHAR(255),
    language VARCHAR(32) NOT NULL DEFAULT 'c',
    source_code TEXT NOT NULL,
    ai_summary TEXT,
    inline_notes JSONB NOT NULL DEFAULT '[]'::jsonb,
    importance_score INT NOT NULL DEFAULT 0,
    is_entry_or_main BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_decompiled_functions_analysis ON decompiled_functions (analysis_id, importance_score DESC);
CREATE INDEX IF NOT EXISTS idx_decompiled_functions_artifact ON decompiled_functions (artifact_id);

