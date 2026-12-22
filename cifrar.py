#!/usr/bin/env python3
"""Cifra o descifra los datos del personal dentro de index.html.  Requiere: pip install cryptography
   Cambiar la clave:   python3 cifrar.py index.html --cambiar
   Las claves se piden por teclado y no quedan guardadas en ningún archivo."""
import base64, getpass, hashlib, json, os, re, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
IT = 600000
PAT = re.compile(r'(<script type="application/json" id="datos">)(.*?)(</script>)', re.S)
b64 = lambda b: base64.b64encode(b).decode()
def norm(t): return re.sub(r'[^a-z0-9]', '', t.lower())
def llave(clave, sal, it): return hashlib.pbkdf2_hmac('sha256', norm(clave).encode(), sal, it, 32)
def cifrar(datos, clave, sal=None):
    sal = sal or os.urandom(16); iv = os.urandom(12)
    plano = json.dumps(datos, ensure_ascii=False, separators=(',', ':')).encode()
    return {'sal': b64(sal), 'it': IT, 'iv': b64(iv), 'ct': b64(AESGCM(llave(clave, sal, IT)).encrypt(iv, plano, None))}
def descifrar(c, clave):
    d = base64.b64decode
    return json.loads(AESGCM(llave(clave, d(c['sal']), c['it'])).decrypt(d(c['iv']), d(c['ct']), None))
if __name__ == '__main__':
    if len(sys.argv) != 3 or sys.argv[2] != '--cambiar': sys.exit(__doc__)
    ruta = sys.argv[1]; html = open(ruta, encoding='utf-8').read(); m = PAT.search(html)
    datos = descifrar(json.loads(m.group(2)), getpass.getpass('Clave actual: '))
    nueva = getpass.getpass('Clave nueva (10 caracteres o más): ')
    if len(norm(nueva)) < 10 or nueva != getpass.getpass('Repetila: '): sys.exit('Muy corta o no coincide.')
    open(ruta, 'w', encoding='utf-8').write(html[:m.start(2)] + json.dumps(cifrar(datos, nueva)) + html[m.end(2):])
    print('Listo. Subí el index.html nuevo y cambiá VERSION en sw.js.')
