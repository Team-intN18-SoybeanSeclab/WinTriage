"""webshell 模块规则与打分逻辑单测（样本见 tests/samples，均为教学级玩具）。"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wintriage.modules import webshell  # noqa: E402

SAMPLES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "samples")


class TestScoreContent(unittest.TestCase):
    """对 _score_content 的直接规则验证。"""

    def test_php_eval_request_scores_high(self):
        data = b"<?php @eval($_POST['cmd']); ?>"
        score, hits = webshell._score_content(r"C:\web\shell.php", data)
        self.assertGreaterEqual(score, webshell.SCORE_HIGH)
        self.assertTrue(any("eval" in h for h in hits))

    def test_php_variable_function_call(self):
        # $_POST['fn']() 形式的动态调用
        data = b"<?php $f = $_POST['fn']; $f(); ?>"
        score, hits = webshell._score_content(r"C:\web\a.php", data)
        self.assertEqual(score, 0)  # 赋值本身不命中动态调用

        data2 = b"<?php $_POST['fn']($_GET['x']); ?>"
        score2, hits2 = webshell._score_content(r"C:\web\a.php", data2)
        self.assertGreaterEqual(score2, webshell.SCORE_MEDIUM)

    def test_base64_plus_eval_combination(self):
        data = b"<?php eval(base64_decode('ZXZhbA==')); ?>"
        score, hits = webshell._score_content(r"C:\web\b.php", data)
        self.assertTrue(any("组合" in h for h in hits))
        self.assertGreaterEqual(score, webshell.SCORE_HIGH)

    def test_clean_php_not_reported(self):
        data = b"<?php echo 'hello'; ?>"
        score, hits = webshell._score_content(r"C:\web\index.php", data)
        self.assertEqual(score, 0)
        self.assertEqual(hits, [])

    def test_long_line_heuristic(self):
        payload = b"<?php $x = '" + b"A" * 600 + b"'; eval($x); ?>"
        score, hits = webshell._score_content(r"C:\web\c.php", payload)
        self.assertTrue(any("超长行" in h for h in hits))

    def test_entropy_heuristic(self):
        # 高熵内容（均匀字节）+ base64_decode 关键字
        data = bytes(range(256)) * 20 + b"base64_decode("
        score, hits = webshell._score_content(r"C:\web\d.php", data)
        self.assertTrue(any("高熵" in h for h in hits))

    def test_random_filename_heuristic(self):
        data = b"<?php eval('x'); ?>"
        _, hits = webshell._score_content(r"C:\web\x9q2wz8kv.php", data)
        self.assertTrue(any("随机文件名" in h for h in hits))
        # 正常命名不命中
        _, hits2 = webshell._score_content(r"C:\web\index.php", data)
        self.assertFalse(any("随机文件名" in h for h in hits2))

    def test_upload_dir_bonus(self):
        data = b"<?php system($_GET['c']); ?>"  # 基础命中 medium 档
        score_plain, _ = webshell._score_content(r"C:\web\pages\a.php", data)
        score_upload, hits = webshell._score_content(
            r"C:\web\upload\a.php", data)
        self.assertEqual(score_upload, score_plain + webshell.UPLOAD_DIR_BONUS)
        self.assertTrue(any("上传目录" in h for h in hits))

    def test_family_signature(self):
        data = b"<?php /* rebeyond */ class A {} ?>"
        score, hits = webshell._score_content(r"C:\web\e.php", data)
        self.assertGreaterEqual(score, webshell.SCORE_HIGH)
        self.assertTrue(any("冰蝎" in h for h in hits))

    def test_asp_and_jsp_rules(self):
        asp = b"<% Set s = CreateObject(\"WScript.Shell\") %>"
        score_asp, _ = webshell._score_content(r"C:\web\a.asp", asp)
        self.assertGreaterEqual(score_asp, webshell.SCORE_MEDIUM)

        jsp = b"<% Runtime.getRuntime().exec(request.getParameter(\"c\")); %>"
        score_jsp, _ = webshell._score_content(r"C:\web\b.jsp", jsp)
        self.assertGreaterEqual(score_jsp, webshell.SCORE_MEDIUM)


class TestSamplesScan(unittest.TestCase):
    """对 tests/samples 的端到端扫描：两个演示样本应命中 high，干净样本不报告。"""

    @classmethod
    def setUpClass(cls):
        cls.result = webshell.run({"paths": [SAMPLES_DIR]})

    def test_status_ok(self):
        self.assertEqual(self.result.status, "ok")
        self.assertEqual(self.result.stats["scanned_files"], 3)

    def test_demo_samples_reported_high(self):
        titles = [f.title for f in self.result.findings]
        php = [f for f in self.result.findings if "webshell_demo.php" in f.title]
        asp = [f for f in self.result.findings if "webshell_demo.asp" in f.title]
        self.assertEqual(len(php), 1, msg=f"php 样本未命中: {titles}")
        self.assertEqual(len(asp), 1, msg=f"asp 样本未命中: {titles}")
        self.assertEqual(php[0].severity, "high")
        self.assertEqual(asp[0].severity, "high")

    def test_clean_sample_not_reported(self):
        self.assertFalse(any("clean_demo.php" in f.title
                             for f in self.result.findings))

    def test_skipped_when_no_path(self):
        res = webshell.run({"paths": []})
        # 未给 --path 且默认 wwwroot 不存在时应 skipped（存在则为 ok）
        self.assertIn(res.status, ("ok", "skipped"))
        if res.status == "skipped":
            self.assertIn("--path", res.note)


if __name__ == "__main__":
    unittest.main()
