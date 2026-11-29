"""화면 문구가 근거 없는 단정을 하지 않는지 소스 텍스트로 검사한다(과장 표현 재발 방지)."""
import unittest
from pathlib import Path

VIEWS = Path(__file__).resolve().parents[1] / "streamlit_app" / "views"


def source(name):
    return (VIEWS / name).read_text(encoding="utf-8")


class WordingTests(unittest.TestCase):
    def test_home_does_not_call_clusters_verified_attack_types(self):
        text = source("home.py")
        self.assertNotIn("AI가 묶은 공격 유형", text)      # '공격 유형'은 검증되지 않은 분류를 단정한다
        self.assertNotIn("AI로 비슷한 것끼리 분류", text)

    def test_block_recommendations_warn_about_false_positives(self):
        for name in ("home.py", "overview.py"):
            text = source(name)
            self.assertNotIn("개 방화벽 차단'", text, f"{name}: 차단을 단정하는 문구")
            self.assertIn("오탐", text, f"{name}: 차단 전 오탐 확인 안내가 필요하다")


if __name__ == "__main__":
    unittest.main()
