"""Optional exporters that tie the prototype to standard tooling for the paper.

Both are off by default and add NO runtime service dependency -- they just write
files. Enable via ``export.neo4j`` / ``export.elk`` in the config.
"""
from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

from zt_graphrisk.data.profiles import Population
from zt_graphrisk.logging_utils import get_logger

logger = get_logger(__name__)


def export_elk(df: pd.DataFrame, out_path: str | Path) -> Path:
    """Write events as newline-delimited JSON (ELK / Elasticsearch bulk-ish)."""
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        for rec in df.to_dict(orient="records"):
            rec = {k: (v.isoformat() if isinstance(v, pd.Timestamp) else v) for k, v in rec.items()}
            fh.write(json.dumps(rec, default=str) + "\n")
    logger.info("ELK NDJSON export: %s (%d docs)", out_path, len(df))
    return out_path


def export_neo4j(df: pd.DataFrame, population: Population, out_dir: str | Path) -> Path:
    """Write node/edge CSVs plus a load.cypher that builds the identity graph."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    pd.DataFrame({"user_id:ID(User)": population.user_ids}).to_csv(out_dir / "users.csv", index=False)
    pd.DataFrame({"device_id:ID(Device)": population.device_ids}).to_csv(out_dir / "devices.csv", index=False)
    pd.DataFrame({"app_id:ID(App)": population.app_ids}).to_csv(out_dir / "apps.csv", index=False)
    pd.DataFrame({"resource_id:ID(Resource)": population.resource_ids}).to_csv(
        out_dir / "resources.csv", index=False
    )

    edges = df[
        ["user_id", "device_id", "app_id", "resource_id", "timestamp", "is_malicious", "attack_type"]
    ].copy()
    edges["timestamp"] = edges["timestamp"].astype(str)
    edges.to_csv(out_dir / "access_edges.csv", index=False)

    cypher = """// ZT-GraphRisk -> Neo4j loader (run with: cypher-shell < load.cypher)
// Place the CSVs in Neo4j's import directory first.
LOAD CSV WITH HEADERS FROM 'file:///users.csv' AS r
MERGE (:User {id: r.`user_id:ID(User)`});
LOAD CSV WITH HEADERS FROM 'file:///devices.csv' AS r
MERGE (:Device {id: r.`device_id:ID(Device)`});
LOAD CSV WITH HEADERS FROM 'file:///apps.csv' AS r
MERGE (:App {id: r.`app_id:ID(App)`});
LOAD CSV WITH HEADERS FROM 'file:///resources.csv' AS r
MERGE (:Resource {id: r.`resource_id:ID(Resource)`});
LOAD CSV WITH HEADERS FROM 'file:///access_edges.csv' AS r
MATCH (u:User {id: r.user_id}), (d:Device {id: r.device_id}),
      (a:App {id: r.app_id}), (res:Resource {id: r.resource_id})
MERGE (u)-[:USES {ts: r.timestamp, malicious: r.is_malicious}]->(d)
MERGE (d)-[:RUNS {ts: r.timestamp}]->(a)
MERGE (a)-[:ACCESSES {ts: r.timestamp, malicious: r.is_malicious}]->(res)
MERGE (u)-[:EFFECTIVE_ACCESS {ts: r.timestamp, attack: r.attack_type}]->(res);
"""
    (out_dir / "load.cypher").write_text(cypher, encoding="utf-8")
    logger.info("Neo4j export: %s (nodes + access_edges.csv + load.cypher)", out_dir)
    return out_dir
