"""Unit tests for the notes auth backend. Run: python -m unittest -v (from backend/)."""
import os
import unittest
from unittest import mock

import app as notes_app

ENV = {
    'NOTES_CREDENTIAL': 'me@example.com:correct horse',
    'NOTES_SESSION_SECRET': 'x' * 48,
}


class AuthTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.dict(os.environ, ENV, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.client = notes_app.app.test_client()

    def login(self, id_='me@example.com', pw='correct horse'):
        return self.client.post('/notes/api/auth', json={'id': id_, 'password': pw})

    def test_no_cookie_is_refused(self):
        self.assertEqual(self.client.get('/notes/api/session').status_code, 401)

    def test_wrong_password_is_refused_and_sets_no_cookie(self):
        r = self.login(pw='wrong')
        self.assertEqual(r.status_code, 401)
        self.assertNotIn('Set-Cookie', r.headers)
        self.assertEqual(self.client.get('/notes/api/session').status_code, 401)

    def test_wrong_identifier_is_refused(self):
        self.assertEqual(self.login(id_='other@example.com').status_code, 401)

    def test_non_string_fields_are_refused(self):
        r = self.client.post('/notes/api/auth', json={'id': ['me@example.com'], 'password': 1})
        self.assertEqual(r.status_code, 401)

    def test_valid_login_sets_httponly_cookie_and_session_is_accepted(self):
        r = self.login()
        self.assertEqual(r.status_code, 200)
        cookie = r.headers['Set-Cookie']
        self.assertIn('notes_session=', cookie)
        self.assertIn('HttpOnly', cookie)
        self.assertIn('Secure', cookie)
        self.assertIn('SameSite=Strict', cookie)
        self.assertEqual(self.client.get('/notes/api/session').status_code, 204)

    def test_tampered_cookie_is_refused(self):
        self.login()
        token = self.client.get_cookie('notes_session').value
        self.client.set_cookie('notes_session', token[:-2] + ('AA' if token[-2:] != 'AA' else 'BB'))
        self.assertEqual(self.client.get('/notes/api/session').status_code, 401)

    def test_cookie_signed_with_other_secret_is_refused(self):
        self.login()
        with mock.patch.dict(os.environ, {'NOTES_SESSION_SECRET': 'y' * 48}):
            self.assertEqual(self.client.get('/notes/api/session').status_code, 401)

    def test_expired_cookie_is_refused(self):
        self.login()
        with mock.patch.object(notes_app, 'SESSION_MAX_AGE', -1):
            self.assertEqual(self.client.get('/notes/api/session').status_code, 401)

    def test_logout_clears_cookie(self):
        self.login()
        self.client.post('/notes/api/logout')
        self.assertEqual(self.client.get('/notes/api/session').status_code, 401)

    def test_missing_secret_is_misconfigured(self):
        with mock.patch.dict(os.environ, {'NOTES_SESSION_SECRET': ''}):
            self.assertEqual(self.login().status_code, 500)
            self.assertEqual(self.client.get('/notes/api/session').status_code, 401)

    def test_legacy_keyring_credential_fallback(self):
        env = {'KEYRING_CREDENTIAL': 'old@example.com:pw', 'NOTES_SESSION_SECRET': 'x' * 48}
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(self.login('old@example.com', 'pw').status_code, 200)

    def test_old_keyring_route_is_gone(self):
        r = self.client.post('/keyring/api/auth', json={'id': 'me@example.com', 'password': 'correct horse'})
        self.assertEqual(r.status_code, 404)


if __name__ == '__main__':
    unittest.main()
