"""Regression tests for daharness Cluster A fixes ([R1]-[R9])."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import sys
from pathlib import Path

import pytest

from constants import TransportType
from daharness.models import ToolManifest
from daharness.registry import OllamaEmbeddingFunction, ToolRegistry
from daharness.vector_store import VectorStore


# --- [R1] _embed_text invokes OllamaEmbeddingFunction.__call__ ---------------


def test_embed_text_uses_embedding_model_call(tmp_path, monkeypatch):
    monkeypatch.setattr(ToolRegistry, "_DB_PATH", tmp_path / "tool_registry.db")
    monkeypatch.setenv("EMBED_URL", "http://ambient-wrong.invalid/api/embed")
    calls: list[list[str]] = []

    class _FakeOllama(OllamaEmbeddingFunction):
        async def __call__(self, texts: list[str]) -> list[list[float]]:
            calls.append(list(texts))
            return [[0.25, 0.75] for _ in texts]

    reg = ToolRegistry(embedding_model=_FakeOllama(model_name="pinned", embed_url="http://pinned.invalid"))
    try:
        vec = asyncio.run(reg._embed_text("scan ports"))
        assert vec == [0.25, 0.75]
        assert calls == [["scan ports"]]
    finally:
        reg.client.close()


# --- [R2] cross-process freshness + NULL/corrupt blob skipping ---------------


def test_vector_store_sees_external_writes_and_skips_null_corrupt_blobs(tmp_path):
    db_path = tmp_path / "vec.db"
    store = VectorStore(str(db_path))
    try:
        coll = store.get_or_create_collection("items")
        coll.add(["a"], [[1.0, 0.0]], documents=["alpha"])

        # External connection simulates another process re-indexing + inserting
        # a NULL embedding and a non-float32-aligned corrupt blob.
        ext = sqlite3.connect(str(db_path))
        try:
            ext.execute(
                "INSERT INTO vs_items (id, embedding, document, metadata) VALUES (?, ?, ?, ?)",
                ("null_row", None, "null", "{}"),
            )
            ext.execute(
                "INSERT INTO vs_items (id, embedding, document, metadata) VALUES (?, ?, ?, ?)",
                ("corrupt_row", b"123", "bad", "{}"),
            )
            import numpy as np
            ext.execute(
                "INSERT INTO vs_items (id, embedding, document, metadata) VALUES (?, ?, ?, ?)",
                ("b", np.asarray([0.0, 1.0], dtype=np.float32).tobytes(), "beta", "{}"),
            )
            ext.commit()
        finally:
            ext.close()

        res = coll.query([[0.0, 1.0]], n_results=5)
        assert res["ids"][0][0] == "b"
        assert "null_row" not in res["ids"][0]
        assert "corrupt_row" not in res["ids"][0]
    finally:
        store.close()


# --- [R3] add/upsert length validation, falsy [], atomic rollback ------------


def test_vector_store_add_upsert_validate_lengths_and_rollback(tmp_path):
    store = VectorStore(str(tmp_path / "vec.db"))
    try:
        coll = store.get_or_create_collection("batch")
        coll.add(["existing"], [[1.0, 0.0]], metadatas=[{"k": "v"}], documents=["doc"])

        # Empty list must NOT be treated as falsy / None.
        with pytest.raises(ValueError, match="metadatas"):
            coll.add(["x"], [[1.0, 0.0]], metadatas=[])
        with pytest.raises(ValueError, match="documents"):
            coll.upsert(["x"], [[1.0, 0.0]], documents=[])
        with pytest.raises(ValueError, match="embeddings"):
            coll.add(["x", "y"], [[1.0, 0.0]])

        # Duplicate on second element must roll back the first element too.
        with pytest.raises(ValueError, match="Duplicate id"):
            coll.add(["new_first", "existing"], [[0.0, 1.0], [1.0, 0.0]])
        assert not store._conn.in_transaction
        assert coll.get(ids=["new_first"])["ids"] == []
    finally:
        store.close()


# --- [R4] mixed embedding dimensions skipped cleanly -------------------------


def test_vector_store_query_skips_dimension_mismatch(tmp_path):
    store = VectorStore(str(tmp_path / "vec.db"))
    try:
        coll = store.get_or_create_collection("dims")
        coll.add(
            ["dim2", "dim3"],
            [[1.0, 0.0], [0.0, 1.0, 0.0]],
            documents=["two", "three"],
        )
        res = coll.query([[1.0, 0.0]], n_results=5)
        assert res["ids"][0] == ["dim2"]
    finally:
        store.close()


# --- [R5] _NO_LOCAL_TOOL checks only module-level True -----------------------


def test_extract_module_profile_no_local_tool_scoping(tmp_path):
    reg = ToolRegistry.__new__(ToolRegistry)

    p_false = tmp_path / "m_false.py"
    p_false.write_text('"""doc"""\n_NO_LOCAL_TOOL = False\n', encoding="utf-8")
    assert not reg.extract_module_profile(p_false).get("_no_local_tool")

    p_local = tmp_path / "m_local.py"
    p_local.write_text('"""doc"""\ndef f():\n    _NO_LOCAL_TOOL = True\n', encoding="utf-8")
    assert not reg.extract_module_profile(p_local).get("_no_local_tool")

    p_override = tmp_path / "m_override.py"
    p_override.write_text('"""doc"""\n_NO_LOCAL_TOOL = True\n_NO_LOCAL_TOOL = False\n', encoding="utf-8")
    assert not reg.extract_module_profile(p_override).get("_no_local_tool")

    p_true = tmp_path / "m_true.py"
    p_true.write_text('"""doc"""\n_NO_LOCAL_TOOL = True\n', encoding="utf-8")
    assert reg.extract_module_profile(p_true).get("_no_local_tool") is True

    p_ann = tmp_path / "m_ann.py"
    p_ann.write_text('"""doc"""\n_NO_LOCAL_TOOL: bool = True\n', encoding="utf-8")
    assert reg.extract_module_profile(p_ann).get("_no_local_tool") is True


# --- [R6] & [R8] discover_local_tools honors root & skips inherited methods --


def test_discover_local_tools_honors_root_and_skips_inherited_methods(tmp_path, monkeypatch):
    mod_name = "cluster_a_disc_sample"
    sample = tmp_path / f"{mod_name}.py"
    sample.write_text(
        '''"""Sample discovery module."""
from constants import framework_tool

class Base:
    @framework_tool("Base tool doc")
    def base_tool(self):
        return "base"

    @framework_tool("Overridden doc")
    def override_tool(self):
        return "base-override"

class Sub(Base):
    @framework_tool("Sub override doc")
    def override_tool(self):
        return "sub-override"
''',
        encoding="utf-8",
    )
    reg = ToolRegistry.__new__(ToolRegistry)
    old_sys_path = list(sys.path)
    try:
        manifests = reg.discover_local_tools(root=tmp_path)
        ids = {m.module_id for m in manifests}
        assert f"{mod_name}.Base.base_tool" in ids
        assert f"{mod_name}.Base.override_tool" in ids
        assert f"{mod_name}.Sub.override_tool" in ids
        assert f"{mod_name}.Sub.base_tool" not in ids
        # Only tools from tmp_path — none from ALLOWED_TOOL_ROOTS.
        assert all(m.module_id.startswith(mod_name) for m in manifests)
    finally:
        sys.modules.pop(mod_name, None)
        sys.path[:] = old_sys_path


# --- [R7] change detection, result_digest_ref round-trip, empty-doc guard ----


def test_registry_change_detection_digest_ref_and_empty_doc_guard(tmp_path, monkeypatch):
    monkeypatch.setattr(ToolRegistry, "_DB_PATH", tmp_path / "tool_registry.db")
    embed_calls = 0

    class _CountingEmbed(OllamaEmbeddingFunction):
        async def __call__(self, texts: list[str]) -> list[list[float]]:
            nonlocal embed_calls
            embed_calls += 1
            return [[1.0, 0.0] for _ in texts]

    reg = ToolRegistry(embedding_model=_CountingEmbed(model_name="m", embed_url="http://x"))
    try:
        base = ToolManifest(
            module_id="aux.demo.r7",
            internal_semantic_capability="scan thing",
            external_sanitized_description="desc v1",
            implementation_path="aux.demo.r7",
            internal_semantics="sem v1",
            transport=TransportType.BRAIN_DISPATCH,
            tags=("recon",),
            result_digest_ref="mod.digest_v1",
        )
        asyncio.run(reg.register_tool(base))
        assert embed_calls == 1

        # Exact same manifest -> skipped
        asyncio.run(reg.register_tool(base))
        assert embed_calls == 1

        # Each metadata field change triggers re-embed
        for patch in (
            {"tags": ("web",)},
            {"external_sanitized_description": "desc v2"},
            {"internal_semantics": "sem v2"},
            {"result_digest_ref": "mod.digest_v2"},
        ):
            base = base.model_copy(update=patch)
            asyncio.run(reg.register_tool(base))

        assert embed_calls == 5

        got = asyncio.run(reg.find_tool_by_id("aux.demo.r7"))
        assert got is not None
        assert got.result_digest_ref == "mod.digest_v2"
        found = asyncio.run(reg.find_tools("scan thing", top_k=1))
        assert found[0].result_digest_ref == "mod.digest_v2"

        # Empty document must return None, never "{}"
        reg.collection._conn.execute(
            "INSERT INTO vs_tool_inventory (id, embedding, document, metadata) VALUES (?, ?, ?, ?)",
            ("aux.demo.empty_doc", b"\x00\x00\x80?\x00\x00\x00\x00", "", json.dumps({"internal_semantics": "x"})),
        )
        reg.collection._conn.commit()
        assert asyncio.run(reg.find_tool_by_id("aux.demo.empty_doc")) is None
    finally:
        reg.client.close()


# --- [R9] list_collections escapes '_' wildcard in LIKE ----------------------


def test_list_collections_escapes_like_underscore_wildcard(tmp_path):
    store = VectorStore(str(tmp_path / "vec.db"))
    try:
        store.get_or_create_collection("real_one")
        store._conn.execute("CREATE TABLE vsXdecoy (id TEXT PRIMARY KEY)")
        store._conn.commit()
        names = {c.name for c in store.list_collections()}
        assert names == {"real_one"}
    finally:
        store.close()
