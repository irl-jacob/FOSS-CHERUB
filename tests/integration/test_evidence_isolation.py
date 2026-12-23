"""Final-beta invariants using real SQLite evidence and synthetic repositories."""
from dataclasses import asdict
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

import numpy as np

from app.services.export_service import to_json, to_sarif
from app.services.result import LLMReviewResult, ReviewResult
from app.services.review_service import ReviewService
from crag.db import CRAGDatabase
from crag.pipeline import CRAGPipeline
from crag.refinement.context_refiner import ContextRefiner
from crag.retrieval.fusion import fuse_candidates
from crag.retrieval.historical import HistoricalRetriever
from crag.retrieval.lexical import LexicalRetriever
from crag.retrieval.semantic import SemanticRetriever
from crag.retrieval.structural import StructuralRetriever
from crag.review import Reviewer
from crag.schemas import CodeUnit, RetrievalCandidate


class TestEvidenceIsolation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = str(Path(self.tmp.name) / 'evidence.db')
        self.db = CRAGDatabase(self.path)
        self.addCleanup(lambda: self.db.close())
        self.repo = self.db.create_repository('/synthetic/a')
        self.other = self.db.create_repository('/synthetic/b')
        self.old = self.db.create_snapshot(self.repo, 'HEAD')
        self.old_unit = self.unit(self.repo, self.old, 'old')
        self.snapshot = self.db.create_snapshot(self.repo, 'HEAD')
        self.current = self.unit(self.repo, self.snapshot, 'current')
        self.foreign_snapshot = self.db.create_snapshot(self.other, 'HEAD')
        self.foreign = self.unit(self.other, self.foreign_snapshot, 'foreign')
        self.db.commit()

    def unit(self, repository, snapshot, name, path='query.py', content=None):
        text = content or f'def isolationprobe():\n    return "{name}"\n'
        uid = self.db.upsert_code_unit(repository_id=repository, snapshot_id=snapshot,
            path=path, language='python', unit_type='function', start_line=1, end_line=2,
            content=text, content_hash=self.db.sha256(text), file_hash=self.db.sha256(text),
            name='isolationprobe', qualified_name='query.isolationprobe')
        self.db.upsert_symbol(repository, uid, 'isolationprobe', 'query.isolationprobe',
                              'function', 'python', path, 1)
        return CodeUnit(**self.db.get_code_unit(uid))

    def candidate(self, unit, source='fts5'):
        return RetrievalCandidate(unit=unit, source_path=source, score_lexical=.8,
                                  match_reasons=['fts5:isolationprobe'])

    def assert_scope(self, candidates, snapshot=None):
        self.assertTrue(candidates)
        self.assertTrue(all(c.unit.repository_id == self.repo and
                            c.unit.snapshot_id == (snapshot or self.snapshot) for c in candidates))

    def test_lexical_filters_repository_and_snapshot_before_limit(self):
        retriever = LexicalRetriever(self.db)
        for snapshot in (self.old, self.snapshot):
            with self.subTest(snapshot=snapshot):
                self.assert_scope(retriever.retrieve('isolationprobe', self.repo, top_k=1,
                                                    snapshot_id=snapshot), snapshot)
        self.assert_scope(retriever.retrieve('isolationprobe', self.repo))

    def test_foreign_snapshot_rejected(self):
        with self.assertRaises(ValueError):
            LexicalRetriever(self.db).retrieve('isolationprobe', self.repo,
                                              snapshot_id=self.foreign_snapshot)

    def test_semantic_filters_vectors_and_returns_complete_identity(self):
        self.db.ensure_embedding_model('vectors', 'probe', 'ollama', 2, '1', is_default=1)
        for unit in (self.old_unit, self.current, self.foreign):
            self.db.upsert_code_embedding(unit.id, 'vectors', np.array([1,0],dtype=np.float32).tobytes())
        retriever = SemanticRetriever(self.db)
        with patch.object(retriever, '_embed_query', return_value=np.array([1,0],dtype=np.float32)):
            for snapshot in (self.old, self.snapshot):
                candidates = retriever.retrieve('isolationprobe', self.repo, top_k=1, snapshot_id=snapshot)
                self.assert_scope(candidates, snapshot)
                self.assertEqual(candidates[0].unit.language, 'python')
                self.assertTrue(candidates[0].unit.content_hash)

    def test_structural_symbols_and_neighbors_stay_in_scope(self):
        sibling = self.unit(self.repo, self.snapshot, 'sibling', path='helper.py')
        for target in (sibling, self.old_unit, self.foreign):
            self.db.upsert_call(self.repo, 'query.py', target.name, 2,
                                caller_unit_id=self.current.id, callee_unit_id=target.id)
        retriever = StructuralRetriever(self.db)
        candidates = retriever.retrieve('isolationprobe', self.repo, snapshot_id=self.snapshot)
        self.assert_scope(candidates)
        self.assertEqual({c.unit.id for c in candidates}, {self.current.id, sibling.id})

    def test_historical_uses_captured_snapshot(self):
        retriever = HistoricalRetriever(self.db, self.tmp.name)
        self.assert_scope(retriever.retrieve('query.py', self.repo, snapshot_id=self.old), self.old)

    def test_fusion_preserves_input_scores_reasons_and_snapshot_identity(self):
        original = self.candidate(self.current)
        before = original.model_dump()
        fused = fuse_candidates({'fts5': [original]})
        self.assertEqual(original.model_dump(), before)
        self.assertEqual(fused[0].score_lexical, .8)
        self.assertIn('fts5:isolationprobe', fused[0].match_reasons)
        context = ContextRefiner().refine(fused, None)
        self.assertEqual(context[0]['snapshot_id'], self.snapshot)
        self.assertEqual(context[0]['language'], 'python')

    def test_identical_text_at_distinct_locations_keeps_provenance(self):
        duplicate = self.unit(self.repo, self.snapshot, 'duplicate', path='duplicate.py',
                              content=self.current.content)
        context = ContextRefiner().refine([self.candidate(self.current), self.candidate(duplicate)], None)
        self.assertEqual({c['path'] for c in context}, {'query.py', 'duplicate.py'})

    def test_pipeline_freezes_snapshot_and_reports_rogue_and_failed_paths(self):
        lexical = LexicalRetriever(self.db)
        original = lexical.retrieve
        def change_latest(**kwargs):
            self.db.create_snapshot(self.repo, 'WORKING_TREE')
            return original(**kwargs)
        lexical.retrieve = change_latest
        rogue = MagicMock(source_path='embedding')
        rogue.retrieve.return_value = [self.candidate(self.foreign, 'embedding')]
        failed = MagicMock(source_path='ast')
        failed.retrieve.side_effect = RuntimeError('private data must not be copied to diagnostics')
        pipeline = CRAGPipeline(self.db, {'lexical':lexical,'semantic':rogue,'structural':failed}, self.tmp.name)
        result = pipeline.review_diff(self.repo, '+isolationprobe()', [], enable_inference=False)
        self.assertTrue(result['context'])
        self.assertEqual({c['snapshot_id'] for c in result['context']}, {self.snapshot})
        errors = result['evaluation']['retrieval_errors']
        self.assertIn('semantic', errors)
        self.assertIn('structural', errors)
        self.assertNotIn('private data', json.dumps(errors))
        self.assertEqual(rogue.retrieve.call_args.kwargs['snapshot_id'], self.snapshot)

    def test_no_initial_snapshot_does_not_pick_up_one_mid_review(self):
        rid = self.db.create_repository('/synthetic/empty')
        rogue = MagicMock(source_path='fts5')
        def create_evidence(**kwargs):
            snap = self.db.create_snapshot(rid, 'HEAD')
            return [self.candidate(self.unit(rid, snap, 'late'))]
        rogue.retrieve.side_effect = create_evidence
        pipeline = CRAGPipeline(self.db, {'lexical':rogue}, self.tmp.name)
        result = pipeline.review_diff(rid, '+isolationprobe()', [], enable_inference=False)
        self.assertEqual(result['context'], [])

    def test_model_cannot_claim_verification_or_cite_missing_evidence(self):
        model = MagicMock()
        model.complete = AsyncMock(return_value=(
            'VERDICT: vulnerable\nCONFIDENCE: 0.9\nREASONING: A suggestion\n'
            'EVIDENCE_CITATIONS: query.py:1-2, query.py:99, foreign.py:1\nSUPPORTED_BY_EVIDENCE: true'))
        context = ContextRefiner().refine([self.candidate(self.current)], None)
        result = Reviewer(self.db, model).review({}, context, self.repo)
        self.assertEqual(result['evidence_citations'], ['query.py:1-2'])
        self.assertEqual(result['verification_status'], 'unverified')
        self.assertFalse(result['is_supported_by_evidence'])

    def test_review_roundtrip_and_exports_preserve_snapshot_and_unverified_status(self):
        pipeline = CRAGPipeline(self.db, {'lexical':LexicalRetriever(self.db)}, self.tmp.name)
        service = ReviewService(self.db, pipeline)
        result = service.review_diff(self.repo, self.tmp.name, '+isolationprobe()', [], enable_inference=False)
        self.db.commit()
        result.llm_review.is_supported_by_evidence = True
        review_id = service.persist_review(result)
        self.db.close()
        self.db = CRAGDatabase(self.path)
        reopened = ReviewService(self.db, None).get_review(review_id)
        self.assertEqual({c.snapshot_id for c in reopened.context}, {self.snapshot})
        self.assertTrue(all(c.language == 'python' for c in reopened.context))
        self.assertFalse(reopened.llm_review.is_supported_by_evidence)
        self.assertEqual(to_json(reopened)['llm_review']['verification_status'], 'unverified')
        sarif = to_sarif(reopened)
        self.assertEqual(sarif['runs'][0]['properties']['verification_status'], 'unverified')
        self.assertTrue(all('unverified' in item['message']['text']
                            for item in sarif['runs'][0]['results']))

    def test_legacy_model_claims_remain_unverified_when_reopened(self):
        service = ReviewService(self.db, None)
        payload = asdict(ReviewResult(repository_id=self.repo,
            llm_review=LLMReviewResult(reasoning='Legacy model output')))
        payload['llm_review']['is_supported_by_evidence'] = True
        row = {'result_payload':json.dumps(payload)}
        self.assertFalse(service._row_to_review_result(row).llm_review.is_supported_by_evidence)

    def test_legacy_foreign_and_unscoped_context_is_quarantined(self):
        for scope in ('', self.snapshot):
            payload = asdict(ReviewResult(repository_id=self.repo))
            payload['context'] = [dict(id=self.foreign.id, repository_id=self.other,
                                      snapshot_id=scope, path='private.py', content='foreign source')]
            payload['evidence_citations'] = ['private.py:1']
            restored = ReviewService._row_to_review_result({'result_payload':json.dumps(payload)})
            self.assertEqual(restored.context, [])
            self.assertEqual(restored.evidence_citations, [])
            self.assertIn('history', restored.evaluation['retrieval_errors'])

    def test_failed_query_embedding_is_reported_as_degraded_retrieval(self):
        self.db.ensure_embedding_model('vectors', 'probe', 'ollama', 2, '1', is_default=1)
        self.db.upsert_code_embedding(self.current.id, 'vectors', np.array([1,0],dtype=np.float32).tobytes())
        semantic = SemanticRetriever(self.db)
        pipeline = CRAGPipeline(self.db, {'semantic':semantic}, self.tmp.name, reviewer=MagicMock())
        pipeline.reviewer.review.return_value = {'verdict':'uncertain'}
        with patch.object(semantic, '_embed_query', return_value=None):
            result = pipeline.review_diff(self.repo, '+isolationprobe()', [], enable_inference=True)
        self.assertIn('semantic', result['evaluation']['retrieval_errors'])

    def test_model_receives_only_scope_and_cannot_promote_support_claim(self):
        spy = MagicMock()
        spy.review.return_value = {'verdict':'vulnerable', 'is_supported_by_evidence':True,
                                  'verification_status':'verified'}
        rogue = MagicMock(source_path='embedding')
        rogue.retrieve.return_value = [self.candidate(self.foreign, 'embedding')]
        pipeline = CRAGPipeline(self.db, {'lexical':LexicalRetriever(self.db), 'semantic':rogue},
                                self.tmp.name, reviewer=spy)
        result = pipeline.review_diff(self.repo, '+isolationprobe()', [], enable_inference=True)
        context = spy.review.call_args.kwargs['context']
        self.assertTrue(context)
        self.assertEqual({c['repository_id'] for c in context}, {self.repo})
        self.assertEqual({c['snapshot_id'] for c in context}, {self.snapshot})
        self.assertFalse(result['llm_review']['is_supported_by_evidence'])
        self.assertEqual(result['llm_review']['verification_status'], 'unverified')

    def test_rogue_refinement_fails_before_model_call(self):
        spy = MagicMock()
        refiner = MagicMock()
        refiner.refine.return_value = [{'repository_id':self.other, 'snapshot_id':self.foreign_snapshot}]
        pipeline = CRAGPipeline(self.db, {'lexical':LexicalRetriever(self.db)}, self.tmp.name,
                                reviewer=spy, refiner=refiner)
        with self.assertRaises(ValueError):
            pipeline.review_diff(self.repo, '+isolationprobe()', [], enable_inference=True)
        spy.review.assert_not_called()

    def test_snapshot_change_is_frozen_in_finding_workflow_too(self):
        lexical = LexicalRetriever(self.db)
        original = lexical.retrieve
        def advance(**kwargs):
            self.db.create_snapshot(self.repo, 'WORKING_TREE')
            return original(**kwargs)
        lexical.retrieve = advance
        result = CRAGPipeline(self.db, {'lexical':lexical}, self.tmp.name).review_finding(
            self.repo, {'file_path':'query.py','message':'isolationprobe'}, enable_inference=False)
        self.assertEqual({c['snapshot_id'] for c in result['context']}, {self.snapshot})

    def test_sarif_labels_range_ai_observations(self):
        from app.services.range_review import RangeReviewResult, RangeCoverage, RangeFinding
        result = RangeReviewResult('base', 'head', 'base', 'review', RangeCoverage(),
                                   findings=[RangeFinding('correctness','low','query.py',1,'Suggestion','llm')])
        sarif = to_sarif(result)['runs'][0]['results'][0]
        self.assertEqual(sarif['properties']['verification_status'], 'unverified')
        self.assertIn('unverified', sarif['message']['text'])
