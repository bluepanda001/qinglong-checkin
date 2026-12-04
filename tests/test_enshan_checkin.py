import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from requests import Response
from requests.exceptions import ReadTimeout

import safe_checkin_wecom as checkin


SIGN_PAGE = "https://www.right.com.cn/forum/erling_qd-sign_in.html"
SIGN_API = "https://www.right.com.cn/forum/plugin.php?id=erling_qd:action&action=sign"
FORMHASH = "1a2b3c4d"
SIGNED_IN_PAGE = (
    "<script>var discuz_uid = '123';</script>"
    f'<input type="hidden" name="formhash" value="{FORMHASH}">'
)
GUEST_PAGE = SIGNED_IN_PAGE.replace("'123'", "'0'")
CHALLENGE_PAGE = '<script>var appkey = "CF_APP_WAF";</script><div id="waf-nc-h5-mask"></div>'
COOKIE = "auth=test-auth; saltkey=test-salt"


def response(body="", status=200, location=None, headers=None):
    reply = Response()
    reply.status_code = status
    reply._content = body.encode("utf-8")
    reply._content_consumed = True
    reply.encoding = "utf-8"
    if headers:
        reply.headers.update(headers)
    if location is not None:
        reply.headers["Location"] = location
    return reply


class EnshanTests(unittest.TestCase):
    def setUp(self):
        self.requests = []
        self.replies = []
        adapter = patch.object(checkin.requests.adapters.HTTPAdapter, "send", side_effect=self.send)
        adapter.start()
        self.addCleanup(adapter.stop)
        persistence = patch.object(checkin, "_persist_enshan_cookie")
        self.persist = persistence.start()
        self.addCleanup(persistence.stop)

    def send(self, request, **kwargs):
        self.requests.append(request)
        destination = urlsplit(request.url)
        self.assertEqual((destination.scheme, destination.netloc), ("https", "www.right.com.cn"))
        if not self.replies:
            self.fail("Unexpected request to the forum")
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        reply.url = request.url
        reply.request = request
        return reply

    def run_checkin(self, *replies):
        self.replies = list(replies)
        result = checkin.enshan_checkin(COOKIE, 1, {})
        self.assertFalse(self.replies, "Expected requests were not sent")
        self.assertNotIn("test-auth", result.message)
        self.assertNotIn("test-salt", result.message)
        return result

    def assert_requests(self, *expected):
        self.assertEqual([(request.method, request.url) for request in self.requests], list(expected))

    def test_200_challenge_stops_without_post_or_persistence(self):
        result = self.run_checkin(response(CHALLENGE_PAGE))
        self.assertFalse(result.ok)
        self.assertIn("安全验证", result.message)
        self.assert_requests(("GET", SIGN_PAGE))
        self.persist.assert_not_called()

    def test_guest_with_formhash_does_not_submit_checkin(self):
        result = self.run_checkin(response(GUEST_PAGE))
        self.assertFalse(result.ok)
        self.assertRegex(result.message, r"登录|Cookie")
        self.assert_requests(("GET", SIGN_PAGE))
        self.persist.assert_not_called()

    def test_read_timeout_reports_failure_without_submitting(self):
        result = self.run_checkin(ReadTimeout("test-auth"))
        self.assertFalse(result.ok)
        self.assertRegex(result.message, r"读|获取|Timeout|网络|超时")
        self.assert_requests(("GET", SIGN_PAGE))
        self.persist.assert_not_called()

    def test_logged_in_and_explicit_success(self):
        result = self.run_checkin(
            response(SIGNED_IN_PAGE), response('{"success": true, "message": "签到成功"}'),
        )
        self.assertTrue(result.ok)
        self.assert_requests(("GET", SIGN_PAGE), ("POST", SIGN_API))
        body = self.requests[1].body
        if isinstance(body, bytes):
            body = body.decode("ascii")
        self.assertEqual(parse_qs(body), {"formhash": [FORMHASH]})

    def test_negative_message_does_not_turn_explicit_failure_into_success(self):
        result = self.run_checkin(
            response(SIGNED_IN_PAGE), response('{"success": false, "message": "未签到成功"}'),
        )
        self.assertFalse(result.ok)
        self.assert_requests(("GET", SIGN_PAGE), ("POST", SIGN_API))

    def test_challenge_from_post_is_not_retried(self):
        result = self.run_checkin(response(SIGNED_IN_PAGE), response(CHALLENGE_PAGE))
        self.assertFalse(result.ok)
        self.assertIn("安全验证", result.message)
        self.assert_requests(("GET", SIGN_PAGE), ("POST", SIGN_API))
        self.persist.assert_not_called()

    def test_get_redirect_is_not_followed(self):
        destinations = ["/forum/member.php?mod=logging&action=login", "https://other.example/forum/"]
        for location in destinations:
            with self.subTest(location=location):
                self.requests.clear()
                result = self.run_checkin(response(status=302, location=location))
                self.assertFalse(result.ok)
                self.assert_requests(("GET", SIGN_PAGE))
                self.persist.assert_not_called()

    def test_tengine_security_header_marks_manual_verify_without_post(self):
        result = self.run_checkin(
            response(
                "<html><body>blocked</body></html>",
                status=200,
                headers={"X-Tengine-Error": "denied by http_security_level_rule"},
            )
        )
        self.assertFalse(result.ok)
        self.assertEqual(result.status, "manual_verify")
        self.assertIn("安全验证", result.message)
        self.assertTrue(result.line().startswith("⚠️ 恩山 账号1:"))
        self.assert_requests(("GET", SIGN_PAGE))
        self.persist.assert_not_called()

    def test_already_signed_in_with_suffix_counts_as_success(self):
        result = self.run_checkin(
            response(SIGNED_IN_PAGE),
            response('{"success": false, "message": "您今日已签到，请明天再来"}'),
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.status, "already")
        self.assertEqual(result.message, "今日已签到")
        self.assert_requests(("GET", SIGN_PAGE), ("POST", SIGN_API))

    def test_explicit_failure_preserves_sanitized_message_without_cookie_leak(self):
        result = self.run_checkin(
            response(SIGNED_IN_PAGE),
            response('{"success": false, "message": "请先绑定手机 test-auth"}'),
        )
        self.assertFalse(result.ok)
        self.assertIn("请先绑定手机", result.message)
        self.assertNotIn("test-auth", result.message)

    def test_wecom_markdown_reports_manual_verify_as_warning_not_failure(self):
        results = [
            checkin.Result("NodeSeek", 1, True, "success", "签到成功"),
            checkin.Result("恩山", 1, False, "manual_verify", checkin.ENSHAN_MANUAL_VERIFY_MSG),
        ]
        md = checkin._wecom_markdown(results)
        self.assertIn('成功：<font color="info">1</font>　失败：<font color="warning">0</font>　待人工验证：1', md)
        self.assertIn("⚠️ **恩山 账号1**", md)
        self.assertIn(f"[前往官方签到页]({SIGN_PAGE})", md)

    def test_unexpected_exception_in_run_site_is_isolated(self):
        self.replies = [RuntimeError("mock-test-auth-secret")]
        with redirect_stdout(io.StringIO()) as buf:
            results = checkin.run_site("enshan", [COOKIE], {})
        self.assertEqual(len(results), 1)
        self.assertFalse(results[0].ok)
        self.assertEqual(results[0].status, "error")
        self.assertIn("RuntimeError", results[0].message)
        self.assertNotIn("test-auth", results[0].message)
        self.assertNotIn("test-auth", buf.getvalue())

    def test_main_exits_zero_when_only_manual_verify_occurs(self):
        self.replies = [
            response(
                CHALLENGE_PAGE,
                status=200,
                headers={"X-Tengine-Error": "denied by http_security_level_rule"},
            )
        ]
        env = {
            "ENSHAN_COOKIE": COOKIE,
            "CHECKIN_DELAY_MAX": "0",
        }
        with patch.dict(checkin.os.environ, env, clear=True):
            with redirect_stdout(io.StringIO()):
                code = checkin.main()
        self.assertEqual(code, 0)
