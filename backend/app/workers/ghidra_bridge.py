"""
Ghidra Bridge Worker.
Communicates with the Headless PyGhidra Microservice via async HTTP.
"""

import logging
from typing import Any, Dict, List, Optional
from uuid import UUID

import httpx
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.db.orm import ArtifactModel, GhidraAnnotationModel, KnowledgeNodeModel
from app.db.models import GhidraAnnotationType, KnowledgeNodeType

logger = logging.getLogger("marea.workers.ghidra_bridge")


class GhidraBridgeError(Exception):
    pass


class GhidraBridge:
    """Async HTTP client to interface with the ghidra-worker microservice."""
    
    def __init__(self, db: AsyncSession, base_url: str = "http://ghidra-worker:8001"):
        self.db = db
        self.base_url = base_url

    async def _post(self, endpoint: str, json_data: dict, max_retries: int = 3) -> dict:
        import asyncio
        last_error = None
        for attempt in range(max_retries):
            async with httpx.AsyncClient(base_url=self.base_url, timeout=120.0) as client:
                try:
                    res = await client.post(endpoint, json=json_data)
                    if res.status_code == 404 and attempt < max_retries - 1:
                        logger.warning(
                            f"Ghidra worker returned 404 on {endpoint} (attempt {attempt + 1}/{max_retries}), retrying in 1s..."
                        )
                        await asyncio.sleep(1.0)
                        continue
                    res.raise_for_status()
                    return res.json()
                except httpx.HTTPStatusError as e:
                    last_error = e
                    if e.response.status_code == 404 and attempt < max_retries - 1:
                        logger.warning(
                            f"Ghidra worker 404 on {endpoint} (attempt {attempt + 1}/{max_retries}): {e.response.text}, retrying..."
                        )
                        await asyncio.sleep(1.0)
                        continue
                    logger.error(f"Ghidra worker HTTP error on {endpoint}: {e.response.text}")
                    raise GhidraBridgeError(f"HTTP {e.response.status_code}: {e.response.text}")
                except Exception as e:
                    last_error = e
                    if attempt < max_retries - 1:
                        logger.warning(
                            f"Ghidra worker connection error on {endpoint} (attempt {attempt + 1}/{max_retries}): {e}, retrying..."
                        )
                        await asyncio.sleep(1.0)
                        continue
                    logger.error(f"Ghidra worker connection error on {endpoint}: {e}")
                    raise GhidraBridgeError(str(e))
        if last_error:
            raise GhidraBridgeError(str(last_error))
        return {}

    async def list_functions(self, analysis_id: UUID, artifact_id: UUID, skip_thunks: bool = True) -> List[dict]:
        artifact = await self._get_artifact(artifact_id)
        req = {
            "sha256": artifact.sha256,
            "analysis_id": str(analysis_id),
            "artifact_index": artifact.artifact_index,
            "skip_thunks": skip_thunks
        }
        res = await self._post("/tools/list-functions", req)
        return res.get("functions", [])

    async def decompile(self, analysis_id: UUID, artifact_id: UUID, address: str) -> dict:
        artifact = await self._get_artifact(artifact_id)
        req = {
            "sha256": artifact.sha256,
            "analysis_id": str(analysis_id),
            "artifact_index": artifact.artifact_index,
            "address": address
        }
        res = await self._post("/tools/decompile", req)
        c_code = res.get("decompiled_c") or res.get("c_code") or res.get("pseudocode", "")
        res["decompiled_c"] = c_code
        res["c_code"] = c_code
        return res

    async def xrefs(self, analysis_id: UUID, artifact_id: UUID, address: str) -> dict:
        artifact = await self._get_artifact(artifact_id)
        req = {
            "sha256": artifact.sha256,
            "analysis_id": str(analysis_id),
            "artifact_index": artifact.artifact_index,
            "address": address
        }
        return await self._post("/tools/xrefs", req)

    async def read_bytes(self, analysis_id: UUID, artifact_id: UUID, address_or_offset: str, size: int) -> dict:
        artifact = await self._get_artifact(artifact_id)
        req = {
            "sha256": artifact.sha256,
            "analysis_id": str(analysis_id),
            "artifact_index": artifact.artifact_index,
            "address_or_offset": address_or_offset,
            "size": size
        }
        return await self._post("/tools/read-bytes", req)

    async def annotate_and_export(
        self, 
        analysis_id: UUID, 
        artifact_id: UUID, 
        annotations: List[dict]
    ) -> dict:
        artifact = await self._get_artifact(artifact_id)
        req = {
            "sha256": artifact.sha256,
            "analysis_id": str(analysis_id),
            "artifact_index": artifact.artifact_index,
            "annotations": annotations
        }
        
        # 1. Ask worker to apply them & generate .gzf
        res = await self._post("/tools/annotate-and-export", req)
        gzf_path = res.get("gzf_path")
        
        # 2. Persist to DB
        for ann in annotations:
            ann_type = ann["type"]
            val = ann.get("value")
            target_name = ann.get("target_name") or (val if ann_type in ("RENAME_FUNCTION", "RENAME_GLOBAL") else None)
            target_type = ann.get("target_type") or (val if ann_type == "RETYPE_POINTER" else None)
            comment_text = ann.get("comment_text") or (val if ann_type in ("PLATE_COMMENT", "EOL_COMMENT") else None)

            db_ann = GhidraAnnotationModel(
                analysis_id=analysis_id,
                artifact_id=artifact_id,
                annotation_type=ann_type,
                address=ann["address"],
                target_name=target_name,
                target_type=target_type,
                comment_text=comment_text,
                status="APPLIED"
            )
            self.db.add(db_ann)
            
            # 3. Create a KnowledgeNode for RENAME_FUNCTION to track discoveries
            if ann_type == "RENAME_FUNCTION" and target_name:
                kn = KnowledgeNodeModel(
                    analysis_id=analysis_id,
                    node_type=KnowledgeNodeType.FUNCTION.value,
                    label=target_name,
                    properties={"address": ann["address"]},
                    evidence={
                        "artifact_id": str(artifact_id),
                        "address_or_offset": ann["address"],
                        "snippet": f"Renamed function to {target_name}",
                        "description": "Ghidra decompilation insight"
                    }
                )
                self.db.add(kn)

        await self.db.flush()
        return {"gzf_path": gzf_path, "annotations_applied": len(annotations)}

    async def _get_artifact(self, artifact_id: UUID) -> ArtifactModel:
        stmt = select(ArtifactModel).where(ArtifactModel.id == artifact_id)
        res = await self.db.execute(stmt)
        art = res.scalars().first()
        if not art:
            raise GhidraBridgeError(f"Artifact {artifact_id} not found.")
        return art
