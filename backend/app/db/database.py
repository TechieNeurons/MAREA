"""
Async PostgreSQL Database Connection and Session Management.
"""

import os
from pathlib import Path
from typing import AsyncGenerator
import logging

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.config import settings
from app.db.orm import Base

logger = logging.getLogger("marea.db")

# Disable SQLAlchemy query spam by default unless SQL_ECHO=true
sql_echo = os.getenv("SQL_ECHO", "false").lower() == "true"

# Initialize async SQLAlchemy engine with connection pool
engine_kwargs = {
    "echo": sql_echo,
}
if "sqlite" not in settings.DATABASE_URL:
    engine_kwargs.update({
        "pool_size": settings.DB_POOL_SIZE,
        "max_overflow": settings.DB_MAX_OVERFLOW,
        "pool_pre_ping": settings.DB_POOL_PRE_PING,
    })

try:
    engine: AsyncEngine = create_async_engine(
        settings.DATABASE_URL,
        **engine_kwargs
    )
except (ModuleNotFoundError, Exception) as exc:
    # Graceful fallback for local development or tests without PostgreSQL/asyncpg driver installed
    if "asyncpg" in str(exc) and settings.APP_ENV in ("development", "test"):
        logger.warning(
            "asyncpg driver not installed on host; falling back to SQLite for local development."
        )
        engine: AsyncEngine = create_async_engine(
            "sqlite+aiosqlite:///marea_dev.db",
            echo=sql_echo,
        )
    else:
        raise

# Async session factory
AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """
    FastAPI dependency that yields an active async SQLAlchemy session
    and ensures clean rollback on error and proper closing.
    """
    async with AsyncSessionLocal() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


async def check_db_connection() -> bool:
    """
    Executes a simple probe query to verify database connectivity.
    """
    try:
        async with engine.connect() as conn:
            result = await conn.execute(text("SELECT 1"))
            return result.scalar() == 1
    except Exception as exc:
        logger.warning(f"Database healthcheck failed: {exc}")
        return False


async def init_db() -> None:
    """
    Initializes database schema. Uses schema.sql for PostgreSQL 16
    and falls back to ORM metadata create_all for test databases (e.g., SQLite).
    """
    async with engine.begin() as conn:
        if conn.dialect.name == "postgresql":
            schema_file = Path(__file__).parent / "schema.sql"
            if schema_file.exists():
                check_query = text(
                    "SELECT EXISTS (SELECT FROM information_schema.tables WHERE table_name = 'analyses');"
                )
                res = await conn.execute(check_query)
                table_exists = res.scalar()

                if not table_exists:
                    logger.info("Running schema.sql DDL script on PostgreSQL...")
                    raw_conn = await conn.get_raw_connection()
                    await raw_conn.driver_connection.execute(schema_file.read_text(encoding="utf-8"))
                    logger.info("Database schema initialized successfully.")
                else:
                    logger.info("Database schema already exists, verifying incremental migrations...")
                    raw_conn = await conn.get_raw_connection()
                    driver_conn = raw_conn.driver_connection

                    await driver_conn.execute(
                        "ALTER TABLE artifacts ADD COLUMN IF NOT EXISTS triage_metadata JSONB NOT NULL DEFAULT '{}'::jsonb;"
                    )
                    await driver_conn.execute(
                        "CREATE INDEX IF NOT EXISTS idx_artifacts_triage_metadata_gin ON artifacts USING gin (triage_metadata);"
                    )
                    await driver_conn.execute(
                        "ALTER TABLE reports ADD COLUMN IF NOT EXISTS detection_rules JSONB NOT NULL DEFAULT '{}'::jsonb;"
                    )
                    await driver_conn.execute(
                        "CREATE INDEX IF NOT EXISTS idx_reports_detection_rules_gin ON reports USING gin (detection_rules);"
                    )
                    await driver_conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS analysis_events (
                            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                            analysis_id UUID NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
                            seq INT NOT NULL,
                            event_type VARCHAR(64) NOT NULL,
                            agent VARCHAR(64) NOT NULL DEFAULT '',
                            message TEXT NOT NULL DEFAULT '',
                            payload JSONB NOT NULL DEFAULT '{}'::jsonb,
                            created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
                        );
                        CREATE INDEX IF NOT EXISTS idx_analysis_events_analysis_seq ON analysis_events (analysis_id, seq ASC);
                        CREATE INDEX IF NOT EXISTS idx_analysis_events_event_type ON analysis_events (event_type);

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
                        """
                    )
                    # Idempotent incremental constraint migrations
                    constraint_migrations = [
                        (
                            "chk_analysis_status",
                            """
                            ALTER TABLE analyses DROP CONSTRAINT IF EXISTS chk_analysis_status;
                            ALTER TABLE analyses ADD CONSTRAINT chk_analysis_status CHECK (
                                status IN ('PENDING_TRIAGE', 'TRIAGING', 'READY_FOR_AGENTS', 'ANALYZING', 'VERIFYING', 'REPORTING', 'DETECTION_ENGINEERING', 'COMPLETED', 'FAILED')
                            );
                            """
                        ),
                        (
                            "chk_artifact_edge_type",
                            """
                            ALTER TABLE artifacts DROP CONSTRAINT IF EXISTS chk_artifact_edge_type;
                            ALTER TABLE artifacts ADD CONSTRAINT chk_artifact_edge_type CHECK (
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
                            );
                            """
                        ),
                        (
                            "chk_knowledge_node_type",
                            """
                            ALTER TABLE knowledge_nodes DROP CONSTRAINT IF EXISTS chk_knowledge_node_type;
                            ALTER TABLE knowledge_nodes ADD CONSTRAINT chk_knowledge_node_type CHECK (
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
                            );
                            """
                        ),
                        (
                            "chk_knowledge_edge_type",
                            """
                            ALTER TABLE knowledge_edges DROP CONSTRAINT IF EXISTS chk_knowledge_edge_type;
                            ALTER TABLE knowledge_edges ADD CONSTRAINT chk_knowledge_edge_type CHECK (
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
                            );
                            """
                        ),
                        (
                            "chk_analysis_event_type",
                            """
                            ALTER TABLE analysis_events DROP CONSTRAINT IF EXISTS chk_analysis_event_type;
                            ALTER TABLE analysis_events ADD CONSTRAINT chk_analysis_event_type CHECK (
                                event_type IN ('status_change', 'agent_step', 'agent_output', 'agent_log', 'tool_call', 'tool_result', 'error')
                            );
                            """
                        ),
                    ]

                    for c_name, c_sql in constraint_migrations:
                        try:
                            await driver_conn.execute(c_sql)
                            logger.info(f"Verified/updated constraint '{c_name}' successfully.")
                        except Exception as c_err:
                            logger.error(f"Failed to apply constraint migration '{c_name}': {c_err}", exc_info=True)

                    logger.info("Database schema migrations verified.")
            else:
                await conn.run_sync(Base.metadata.create_all)
        else:
            # Testing or fallback engine (e.g., SQLite)
            logger.info("Initializing tables via ORM metadata...")
            await conn.run_sync(Base.metadata.create_all)
            logger.info("ORM metadata tables created successfully.")
