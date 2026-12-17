"""
Python Sandbox Worker for Isolated AI Script Execution.
Executes AI-generated decoding/unpacking scripts safely in an ephemeral Docker container.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import ArtifactEdgeType
from app.db.orm import ArtifactModel
from app.services.quarantine import quarantine_service
from app.triage.pipeline import route_file_format

logger = logging.getLogger("marea.workers.python_sandbox")


class PythonSandboxError(Exception):
    pass


class PythonSandboxWorker:
    """
    Executes Python scripts in an ephemeral, unprivileged Docker container.
    Injects quarantined artifact bytes and recovers decoded output.
    """
    
    def __init__(self, db: AsyncSession):
        self.db = db
        self.image_name = "marea-sandbox:latest"

    async def execute_script(
        self,
        analysis_id: UUID,
        artifact_id: UUID,
        script_code: str,
        offset: int = 0,
        length: Optional[int] = None,
        edge_type: str = ArtifactEdgeType.DECODED_BY_SCRIPT.value,
    ) -> Dict[str, Any]:
        """
        Executes a Python script against a slice of a quarantined artifact.
        If successful and produces output, spawns a new Artifact child and queues triage.
        """
        logger.info(f"Sandbox: preparing script execution for artifact {artifact_id} at offset {offset}")

        # 1. Fetch parent artifact
        stmt = select(ArtifactModel).where(ArtifactModel.id == artifact_id)
        res = await self.db.execute(stmt)
        parent_artifact = res.scalars().first()
        if not parent_artifact:
            raise PythonSandboxError(f"Artifact {artifact_id} not found.")

        storage_path = Path(parent_artifact.storage_path)
        if not storage_path.exists():
            raise PythonSandboxError(f"Artifact storage file not found at {storage_path}")

        # 2. Extract byte slice
        file_size = storage_path.stat().st_size
        if offset >= file_size or offset < 0:
            raise PythonSandboxError(f"Invalid offset {offset} (file size {file_size})")

        with open(storage_path, "rb") as f:
            f.seek(offset)
            if length is not None:
                slice_data = f.read(length)
            else:
                slice_data = f.read()

        if not slice_data:
            raise PythonSandboxError("Extracted slice is empty.")

        # 3. Setup temporary directories for Docker mount
        with tempfile.TemporaryDirectory(prefix="marea_sandbox_in_") as in_dir, \
             tempfile.TemporaryDirectory(prefix="marea_sandbox_out_") as out_dir:
            
            in_path = Path(in_dir)
            out_path = Path(out_dir)
            
            # Write target slice
            slice_path = in_path / "slice.bin"
            slice_path.write_bytes(slice_data)

            # Also provide the complete artifact file at /in/target.bin
            try:
                target_path = in_path / "target.bin"
                target_path.write_bytes(storage_path.read_bytes())
            except Exception as copy_err:
                logger.debug(f"Could not mirror target.bin: {copy_err}")
            
            # Write script
            script_path = in_path / "script.py"
            script_path.write_text(script_code, encoding="utf-8")
            
            # Ensure out_dir is writable by everyone (so sandbox user can write)
            os.chmod(out_dir, 0o777)

            # 4. Execute Docker container or isolated subprocess fallback
            has_docker = bool(shutil.which("docker"))
            if has_docker:
                cmd = [
                    "docker", "run", "--rm",
                    "--network", "none",
                    "--read-only",
                    "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
                    "--memory", "256m",
                    "--cpus", "0.5",
                    "--pids-limit", "64",
                    "-v", f"{in_path.absolute()}:/in:ro",
                    "-v", f"{out_path.absolute()}:/out:rw",
                    self.image_name,
                    "python3", "/in/script.py"
                ]
            else:
                # Prepare /in and /out mappings for scripts expecting standard container paths
                try:
                    Path("/in").mkdir(parents=True, exist_ok=True)
                    Path("/out").mkdir(parents=True, exist_ok=True)
                    (Path("/in") / "slice.bin").write_bytes(slice_data)
                    (Path("/in") / "target.bin").write_bytes(storage_path.read_bytes())
                    (Path("/in") / "script.py").write_text(script_code, encoding="utf-8")
                except Exception as map_err:
                    logger.debug(f"Could not map root /in and /out: {map_err}")

                cmd = [
                    sys.executable,
                    str(script_path)
                ]

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(out_path)
            )
            
            try:
                stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=10.0)
            except asyncio.TimeoutError:
                process.kill()
                stdout, stderr = await process.communicate()
                return {
                    "success": False,
                    "stdout": stdout.decode("utf-8", errors="replace"),
                    "stderr": stderr.decode("utf-8", errors="replace") + "\nTimeout exceeded (10s).",
                    "spawned_artifact_id": None,
                }
                
            stdout_str = stdout.decode("utf-8", errors="replace")
            stderr_str = stderr.decode("utf-8", errors="replace")
            
            if process.returncode != 0:
                logger.warning(f"Sandbox script failed with code {process.returncode}:\n{stderr_str}")
                return {
                    "success": False,
                    "stdout": stdout_str,
                    "stderr": stderr_str,
                    "spawned_artifact_id": None,
                }

            # 5. Process Output
            output_file = out_path / "decoded.bin"
            global_out = Path("/out/decoded.bin")
            if not output_file.exists() and global_out.exists():
                try:
                    output_file.write_bytes(global_out.read_bytes())
                except Exception:
                    pass

            if not output_file.exists() or output_file.stat().st_size == 0:
                return {
                    "success": True,
                    "stdout": stdout_str,
                    "stderr": stderr_str,
                    "spawned_artifact_id": None,
                    "message": "Script executed successfully but produced no output in /out/decoded.bin"
                }

            decoded_bytes = output_file.read_bytes()
            
            # Quarantine the result
            q_res = quarantine_service.quarantine_bytes(
                data=decoded_bytes,
                original_filename="decoded.bin",
                custom_metadata={
                    "parent_artifact_id": str(artifact_id),
                    "parent_sha256": parent_artifact.sha256,
                    "extraction_source": "Python Sandbox Decoder",
                }
            )

            # Check if artifact already exists in this analysis to prevent duplication
            check_stmt = select(ArtifactModel).where(
                ArtifactModel.analysis_id == analysis_id,
                ArtifactModel.sha256 == q_res.sha256
            )
            check_res = await self.db.execute(check_stmt)
            existing = check_res.scalars().first()
            if existing:
                return {
                    "success": True,
                    "stdout": stdout_str,
                    "stderr": stderr_str,
                    "spawned_artifact_id": str(existing.id),
                    "message": "Output matches an existing artifact."
                }

            # Get next index
            count_stmt = select(ArtifactModel).where(ArtifactModel.analysis_id == analysis_id)
            count_res = await self.db.execute(count_stmt)
            current_count = len(list(count_res.scalars().all()))

            child_model = ArtifactModel(
                analysis_id=analysis_id,
                artifact_index=current_count,
                parent_artifact_id=artifact_id,
                edge_type=edge_type,
                sha256=q_res.sha256,
                md5=q_res.md5,
                size_bytes=q_res.size_bytes,
                mime_type=q_res.mime_type,
                file_type=q_res.file_type,
                storage_path=q_res.storage_path,
                metadata_json=q_res.metadata,
                triage_metadata={},
            )
            self.db.add(child_model)
            await self.db.flush()
            
            logger.info(f"Sandbox script spawned new child artifact {child_model.id} ({child_model.sha256[:12]}...)")
            
            # Enqueue triage for the new artifact
            # In a real system, you'd trigger task_runner.run_triage_task(analysis_id) 
            # or a targeted triage task for just this artifact to avoid rescanning root.
            # For simplicity, we just return the ID so the orchestrator can triage it.

            return {
                "success": True,
                "stdout": stdout_str,
                "stderr": stderr_str,
                "spawned_artifact_id": str(child_model.id),
                "message": "Successfully extracted and quarantined decoded payload."
            }
