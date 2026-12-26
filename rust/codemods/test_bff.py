import unittest

from bff import migrate


class Migration(unittest.TestCase):
    def test_nested_and_shorthand(self):
        old = (b"fn f(){let x=BffCookieOptions { cookie: CookieOptions { "
               b"secure: Some(false), ..Default::default() }, max_age, "
               b"..BffCookieOptions::default() };}")
        new = (b"fn f(){let x=BffCookieOptions::default().with_cookie("
               b"CookieOptions::default().with_secure(Some(false))).with_max_age(max_age);}")
        self.assertEqual(migrate(old), new)
        self.assertEqual(migrate(new), new)

    def test_review(self):
        for field in (b"login, ..custom()", b"/* login */ login, ..Default::default()"):
            source = b"fn f(){let x=BffPaths {" + field + b"};}"
            self.assertEqual(migrate(source), source)

    def test_const_and_raw(self):
        source = b"fn f(){let x=BffPaths { r#login, ..Default::default() };}"
        self.assertIn(b".with_login(r#login)", migrate(source))
        self.assertEqual(migrate(b"const " + source), b"const " + source)

    def test_unrelated(self):
        source = b'fn f(){let s="BffPaths { login }"; let x=Other { login };}'
        self.assertEqual(migrate(source), source)
