import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from heimdall.cli import Analyzer, ModelUnavailable, load_semantic, main
from heimdall.types import SemanticResult


class SemanticStub:
    def __init__(self):
        self.calls = 0

    def score(self, code):
        self.calls += 1
        return SemanticResult(.995, 'code_exec', .99, {'code_exec': .99}, 'stub')


class CLITests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.source = Path(self.directory.name) / 'sample.py'
        self.source.write_text('value = 1\n', encoding='utf-8')

    def invoke(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = main(['--file', str(self.source), *args])
        return exit_code, stdout.getvalue(), stderr.getvalue()

    def test_default_ast_does_not_import_ai(self):
        script = (
            "import sys\n"
            "class Block:\n"
            " def find_spec(self, name, *args):\n"
            "  if name.split('.')[0] in {'torch','transformers','huggingface_hub','numpy','tokenizers'}:\n"
            "   raise AssertionError(name)\n"
            "sys.meta_path.insert(0, Block())\n"
            "from heimdall.cli import main\n"
            "raise SystemExit(main(['--file',sys.argv[1],'--json']))\n"
        )
        distribution = Path(__file__).resolve().parents[1] / 'src'
        env = dict(os.environ, PYTHONPATH=str(distribution))
        result = subprocess.run([sys.executable, '-B', '-S', '-c', script, str(self.source)],
                                env=env, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual((data['mode'], data['decision'], data['semantic']), ('ast', 'negative', None))

    def test_text_and_pretty_output(self):
        self.assertIn('Decision: negative', self.invoke()[1])
        code, output, _ = self.invoke('--json', '--pretty')
        self.assertEqual(code, 0)
        self.assertIn('\n  "mode"', output)

    def test_missing_file_returns_input_error(self):
        self.source = self.source.with_name('missing.py')
        code, output, _ = self.invoke('--json')
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(output)['error']['code'], 'input_error')

    def test_input_directory_returns_error_on_stderr(self):
        self.source = self.source.parent
        code, output, error = self.invoke()
        self.assertEqual((code, output), (2, ''))
        self.assertIn('input_error', error)

    def test_syntax_errors_do_not_request_a_model(self):
        self.source.write_text('def broken(\n', encoding='utf-8')
        for mode in ('ast', 'codebert', 'hybrid', 'conditional'):
            with self.subTest(mode=mode), patch('heimdall.cli.load_semantic') as factory:
                code, output, _ = self.invoke('--json', '--mode', mode)
                self.assertEqual(code, 2)
                self.assertEqual(json.loads(output)['decision'], 'error')
                self.assertEqual(json.loads(output)['error']['code'], 'syntax_error')
                factory.assert_not_called()

    def test_model_initialization_error_is_not_negative(self):
        with patch('heimdall.cli.load_semantic', side_effect=ModelUnavailable('cache unavailable')):
            code, output, _ = self.invoke('--json', '--mode', 'codebert')
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(output)['error']['code'], 'model_unavailable')

    def test_codebert_json_uses_one_score_call(self):
        stub = SemanticStub()
        with patch('heimdall.cli.load_semantic', return_value=stub):
            code, output, _ = self.invoke('--json', '--mode', 'codebert')
        self.assertEqual(code, 0)
        self.assertEqual((json.loads(output)['decision'], stub.calls), ('positive', 1))

    def test_hybrid_json_has_legacy_keys_and_analyzes_once(self):
        stub = SemanticStub()
        with patch.dict(sys.modules, {'torch': None, 'transformers': None, 'numpy': None}):
            # The legacy core is loaded only for this path. Supply its semantic annotation dependency.
            from types import ModuleType

            semantic_module = ModuleType('heimdall.engines.semantic')
            semantic_module.SemanticEngine = SemanticStub
            saved_core = sys.modules.pop('heimdall.core', None)
            try:
                with patch.dict(sys.modules, {'heimdall.engines.semantic': semantic_module}), \
                     patch('heimdall.cli.load_semantic', return_value=stub):
                    code, output, _ = self.invoke('--json', '--mode', 'hybrid')
            finally:
                sys.modules.pop('heimdall.core', None)
                if saved_core is not None:
                    sys.modules['heimdall.core'] = saved_core
        self.assertEqual(code, 0)
        self.assertEqual(stub.calls, 1)
        self.assertTrue({'risk_index', 'semantic', 'structural', 'weights', 'notes'} <= json.loads(output).keys())

    def test_conditional_skips_model_when_gate_is_closed(self):
        with patch('heimdall.cli.load_semantic') as factory:
            code, output, _ = self.invoke('--json', '--mode', 'conditional')
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output)['reason'], 'outside_semantic_gate')
        factory.assert_not_called()

    def test_conditional_can_score_a_gated_source(self):
        stub = SemanticStub()
        fixture = 'cursor.execute("SELECT ?", (input(),))\n'
        result = Analyzer('conditional', semantic_factory=lambda: stub).analyze(fixture)
        self.assertEqual((result['reason'], stub.calls), ('semantic_threshold', 1))

    def test_runtime_error_is_not_negative(self):
        with patch.object(Analyzer, 'analyze', side_effect=RuntimeError('analysis failed')):
            code, output, _ = self.invoke('--json')
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(output)['decision'], 'error')


if __name__ == '__main__':
    unittest.main()
