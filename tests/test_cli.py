from contextlib import redirect_stdout
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from anti_fingerprint.catalog import catalog, stack
from anti_fingerprint.cli import main
from anti_fingerprint.catalog import UserError
from anti_fingerprint.deploy import Deployment
from anti_fingerprint.nginx import Config, Nginx
from anti_fingerprint.rules import compile_rules


class CatalogTests(unittest.TestCase):
    def test_list_exact_and_empty_profile_offline(self):
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(main(["list", "node.js"]), 0)
        self.assertIn("No injectable signals", output.getvalue())

    def test_catalog_and_proxy_cookie_semantics(self):
        self.assertEqual(len(catalog()), 1123)
        rules = compile_rules(stack(["1C-Bitrix", "Laravel"]))
        self.assertIn(("Set-Cookie", "1C-Bitrix"), rules.headers)
        self.assertNotIn("laravel_session", dict(rules.headers))
        self.assertIn("window.Laravel", rules.body)

    def test_preview_inputs_are_deterministic(self):
        expected = stack(["WordPress", "PHP"])
        self.assertEqual(stack(["wordpress", "php"]), expected)
        self.assertIn('content="WordPress 0.1.4"', compile_rules(expected).head)


class ConfigTests(unittest.TestCase):
    def test_verified_container_master_can_have_pid_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            conf = root / "nginx.conf"
            conf.write_text("pid nginx.pid; events {} http {}")
            (root / "nginx.pid").write_text("1")
            with patch.object(Nginx, "run", return_value=f"configure arguments: --prefix={tmp}"):
                nginx = Nginx(conf, binary="true")
            tree = Config(conf)
            title = f"nginx: master process nginx -c {conf}".encode()
            with patch.object(Path, "read_bytes", return_value=title), patch("os.path.samefile") as executable:
                executable.return_value = True
                self.assertEqual(nginx.master(tree), 1)
                executable.return_value = False
                with self.assertRaises(UserError):
                    nginx.master(tree)

    def test_include_symlink_and_block_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            conf = root / "nginx.conf"
            site = root / "site with spaces"
            alias = root / "enabled.conf"
            site.write_text('server { listen 8080; server_name "test.local"; '
                            'location ~ "^/a{2}$" { return 200 "${host}"; } }\n')
            alias.symlink_to(site)
            conf.write_text('events {} http { include enabled.conf; }')
            tree = Config(conf)
            block = tree.select("test.local")
            self.assertEqual(block.node.path, site)
            self.assertEqual(block.listen, ("8080",))
            self.assertEqual(block.key, Config(conf).select("test.local").key)


class FakeNginx:
    def __init__(self, path):
        self.path = path
        self.tested = 0
        self.reloaded = 0
        self.fail_test = False
        self.fail_reload = False
        self.missing = []

    def missing_modules(self, _rules, _tree):
        return self.missing

    def master(self, _tree):
        return 123

    def test(self):
        self.tested += 1
        if self.fail_test and self.tested == 2:
            raise UserError("Simulated validation failure")

    def reload(self, _pid, _tree):
        self.reloaded += 1
        if self.fail_reload and self.reloaded == 1:
            raise UserError("Simulated reload failure")


class TransactionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name) / "nginx.conf"
        self.original = """events {}
http {
    server {
        server_name example.test;
        location / { proxy_pass http://localhost:8081; }
        location /api/ { proxy_pass http://localhost:8081; }
    }
}
"""
        path.write_text(self.original)
        self.nginx = FakeNginx(path)
        self.deploy = Deployment(self.nginx)
        self.profile = {"technologies": ["WordPress"], "expand_implies": False}

    def apply(self):
        change = self.deploy.prepare("example.test", None, self.profile)
        with self.deploy.lock():
            self.deploy.commit(change)

    def assert_restored(self):
        self.assertEqual(self.nginx.path.read_text(), self.original)
        self.assertFalse(self.deploy.state.exists())
        self.assertFalse(self.deploy.pending.exists())
        self.assertEqual(list(self.deploy.directory.glob("*.js")), [])

    def test_config_validation_failure_restores_every_file(self):
        self.nginx.fail_test = True
        with self.assertRaisesRegex(UserError, "previous configuration was restored"):
            self.apply()
        self.assert_restored()
        self.assertEqual(self.nginx.reloaded, 0)

    def test_reload_failure_restores_files_and_reloads_original(self):
        self.nginx.fail_reload = True
        with self.assertRaisesRegex(UserError, "previous configuration was restored"):
            self.apply()
        self.assert_restored()
        self.assertEqual(self.nginx.reloaded, 2)

    def test_missing_module_leaves_configuration_untouched(self):
        self.nginx.missing = ["njs"]
        with self.assertRaisesRegex(UserError, "Enable required"):
            self.apply()
        self.assert_restored()
        self.assertEqual(self.nginx.tested, 0)

    def test_managed_edit_is_reported_before_rollback(self):
        self.apply()
        path = self.nginx.path
        path.write_text(path.read_text().replace("buffer_type=buffer", "buffer_type=string", 1))
        with self.assertRaisesRegex(UserError, "Managed configuration was edited"):
            self.deploy.prepare("example.test", None, rollback=True)


if __name__ == "__main__":
    unittest.main()
