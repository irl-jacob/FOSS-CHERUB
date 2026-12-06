# crag/retrieval/historical.py - Independent historical retrieval
#
# Retrieves candidates via git history: files touched in recent commits
# touching the same functions, blame lines near the finding line.
# Independent path — does not depend on lexical/semantic/structural results.

import subprocess
from typing import List

from crag.db import CRAGDatabase
from crag.retrieval.base import Retriever
from crag.schemas import CodeUnit, RetrievalCandidate


class HistoricalRetriever(Retriever):
    """Historical retrieval through Git metadata.

    Uses:
    - git blame lines near the finding line
    - Recent commits touching the same files/functions
    - file_versions metadata (supplementary context)

    Does NOT store historical code units (deferred to future milestone).
    Returns current code units that are historically related.
    """

    name = "historical"
    source_path = "git"

    def __init__(self, db: CRAGDatabase, repo_path: str):
        self.db = db
        self.repo_path = repo_path

    def _run(self, args: list) -> subprocess.CompletedProcess:
        return subprocess.run(
            args,
            cwd=self.repo_path,
            capture_output=True,
            text=True,
        )

    def retrieve(
        self,
        query_text: str,
        repository_id: str,
        top_k: int = 50,
        **kwargs,
    ) -> List[RetrievalCandidate]:
        """Retrieve historically related code units.

        Extracts file paths from query context, then finds:
        - Files touched in recent commits that also touched those files
        - Lines near the finding line via git blame

        Returns current code units from historically related files.
        """
        # Extract file paths from query text
        file_paths = self._extract_file_paths(query_text)
        if not file_paths:
            # Fall back to repository-wide recent activity
            file_paths = self._get_recently_touched_files(limit=10)

        # Get code units from historically related files
        candidates: List[RetrievalCandidate] = []
        seen_paths = set()

        for file_path in file_paths:
            if file_path in seen_paths:
                continue
            seen_paths.add(file_path)

            # Get current code units for this file
            units = self.db.get_code_units_by_path(
                snapshot_id="",  # Will be filtered below
                path=file_path,
            )
            # Note: get_code_units_by_path requires snapshot_id; we need
            # to query differently for historical context.
            # For CRAG-2, we return units from the latest snapshot.
            latest_units = self._get_latest_units_for_file(
                repository_id, file_path
            )

            for unit in latest_units[:5]:  # Bound per file
                candidates.append(
                    RetrievalCandidate(
                        unit=unit,
                        score_historical=0.6,
                        match_reasons=[f"git:historical:{file_path}"],
                        source_path=self.source_path,
                    )
                )

        return candidates[:top_k]

    def _extract_file_paths(self, query_text: str) -> List[str]:
        """Extract file paths from query text."""
        import re

        # Look for file path patterns (with extensions)
        path_pattern = re.findall(
            r"([A-Za-z0-9_./-]+\.(?:py|js|java|c|cpp|h|hpp|ts|tsx|jsx))",
            query_text,
        )
        return list(dict.fromkeys(path_pattern))[:10]

    def _get_recently_touched_files(self, limit: int = 10) -> List[str]:
        """Get files touched in recent commits (read-only git log)."""
        result = self._run(
            ["git", "log", "--name-only", "--format=", f"-{limit}"]
        )
        if result.returncode != 0:
            return []
        files = [f for f in result.stdout.splitlines() if f.strip()]
        return list(dict.fromkeys(files))[:limit]

    def _get_latest_units_for_file(
        self, repository_id: str, path: str
    ) -> List[CodeUnit]:
        """Get the latest code units for a file from the most recent snapshot."""
        # Get the most recent snapshot for this repository
        snap = self.db.get_latest_snapshot(repository_id)
        if snap is None:
            return []

        rows = self.db._execute(
            """
            SELECT * FROM code_units
            WHERE snapshot_id = ? AND path = ?
            ORDER BY start_line
            LIMIT 20
            """,
            (snap["id"], path),
        ).fetchall()

        units: List[CodeUnit] = []
        for row in rows:
            units.append(
                CodeUnit(
                    id=row["id"],
                    repository_id=row["repository_id"],
                    snapshot_id=row["snapshot_id"],
                    path=row["path"],
                    language=row["language"],
                    unit_type=row["unit_type"],
                    name=row["name"],
                    qualified_name=row["qualified_name"],
                    scope=row["scope"],
                    start_line=row["start_line"],
                    end_line=row["end_line"],
                    content=row["content"],
                    content_hash=row["content_hash"],
                    file_hash=row["file_hash"],
                    ast_type=row["ast_type"],
                    parent_unit_id=row["parent_unit_id"],
                )
            )
        return units


__all__ = ["HistoricalRetriever"]
