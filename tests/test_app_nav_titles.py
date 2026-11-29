"""사이드바 메뉴 제목이 깨지지 않았는지(인코딩 손상으로 '?'만 남은 경우) 검사한다. 소스 텍스트만 읽는다."""
import re
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / "streamlit_app" / "app.py"


class NavTitleTests(unittest.TestCase):
    def test_every_page_title_is_readable(self):
        text = APP.read_text(encoding="utf-8")
        titles = re.findall(r"title='([^']*)',\s*icon=':material", text)
        self.assertGreaterEqual(len(titles), 7)  # 홈·상세 현황·세션 조사·탐지 분석·패턴 분석·후보 검토·위협 정보
        for title in titles:
            self.assertNotIn("?", title, f"깨진 메뉴 제목: {title!r}")
            self.assertTrue(re.search(r"[가-힣A-Za-z]", title), f"읽을 수 있는 글자가 없는 제목: {title!r}")

    def test_candidate_review_menu_is_named(self):
        text = APP.read_text(encoding="utf-8")
        self.assertRegex(text, r"candidate_review\.py'\), title='후보 검토'")


if __name__ == "__main__":
    unittest.main()
