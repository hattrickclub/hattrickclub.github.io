"""Cifra la libreta privada de Hat Trick Club para la pestaña "Mi libreta".

Uso:  HTC_CLAVE='la-clave' python3 tools/cifrar.py libreta.json > privado.json

libreta.json (sin cifrar) NUNCA se sube al repositorio: guárdalo fuera de él (por ejemplo en /tmp).
La clave se normaliza igual que en la app: solo letras y números, en minúsculas.
"""
import base64, json, os, re, secrets, sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ITER = 310000


def main():
    clave = re.sub(r'[^a-z0-9]', '', os.environ.get('HTC_CLAVE', '').lower())
    if len(clave) < 8:
        sys.exit('Falta HTC_CLAVE (mínimo 8 letras o números).')
    datos = json.load(open(sys.argv[1], encoding='utf-8'))
    plano = json.dumps(datos, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    salt, iv = secrets.token_bytes(16), secrets.token_bytes(12)
    key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITER).derive(clave.encode())
    ct = AESGCM(key).encrypt(iv, plano, None)
    b = lambda x: base64.b64encode(x).decode()
    json.dump({'v': 1, 'iter': ITER, 'salt': b(salt), 'iv': b(iv), 'data': b(ct)}, sys.stdout)


if __name__ == '__main__':
    main()
