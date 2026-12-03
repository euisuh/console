import hmac
import os

from flask import Flask, jsonify, request
from itsdangerous import BadSignature, URLSafeTimedSerializer

app = Flask(__name__)

COOKIE_NAME = 'notes_session'
SESSION_MAX_AGE = 12 * 60 * 60  # seconds


def _credential():
    # KEYRING_CREDENTIAL is a migration fallback for deployments created
    # before the rename. Remove once every .env uses NOTES_CREDENTIAL.
    raw = os.environ.get('NOTES_CREDENTIAL') or os.environ.get('KEYRING_CREDENTIAL', '')
    parts = raw.split(':', 1)
    if len(parts) != 2 or not parts[0] or not parts[1]:
        return None
    return parts


def _serializer():
    secret = os.environ.get('NOTES_SESSION_SECRET', '')
    if len(secret) < 32:
        return None
    return URLSafeTimedSerializer(secret, salt='notes-session')


def _cookie_secure():
    return os.environ.get('NOTES_COOKIE_SECURE', '1') != '0'


def _eq(a, b):
    return hmac.compare_digest(a.encode('utf-8'), b.encode('utf-8'))


@app.route('/notes/api/auth', methods=['POST'])
def auth():
    cred, ser = _credential(), _serializer()
    if cred is None or ser is None:
        return jsonify({'error': 'Server misconfigured'}), 500

    data = request.get_json(silent=True) or {}
    given_id, given_pw = data.get('id'), data.get('password')
    if not isinstance(given_id, str) or not isinstance(given_pw, str):
        return jsonify({'error': 'Invalid credentials'}), 401
    # Evaluate both comparisons so timing does not reveal which one failed.
    id_ok = _eq(given_id, cred[0])
    pw_ok = _eq(given_pw, cred[1])
    if not (id_ok and pw_ok):
        return jsonify({'error': 'Invalid credentials'}), 401

    resp = jsonify({'ok': True})
    resp.set_cookie(
        COOKIE_NAME, ser.dumps({'sub': cred[0]}),
        max_age=SESSION_MAX_AGE, path='/', httponly=True,
        secure=_cookie_secure(), samesite='Strict',
    )
    return resp, 200


@app.route('/notes/api/session', methods=['GET'])
def session():
    """Used by nginx auth_request: 204 when the cookie is valid, else 401."""
    ser = _serializer()
    token = request.cookies.get(COOKIE_NAME)
    if ser is None or not token:
        return '', 401
    try:
        ser.loads(token, max_age=SESSION_MAX_AGE)
    except BadSignature:  # also covers SignatureExpired
        return '', 401
    return '', 204


@app.route('/notes/api/logout', methods=['POST'])
def logout():
    resp = jsonify({'ok': True})
    resp.delete_cookie(COOKIE_NAME, path='/', httponly=True,
                       secure=_cookie_secure(), samesite='Strict')
    return resp, 200


@app.route('/notes/api/health')
def health():
    return jsonify({'status': 'ok'}), 200


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080)
