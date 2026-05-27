from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
import base64
import os
import re
import uuid
from datetime import datetime


def get_aes_key(config_key):
    """确保AES密钥为16字节"""
    key = config_key.encode('utf-8')
    if len(key) < 16:
        key = key.ljust(16, b'\0')
    return key[:16]


def aes_encrypt(plaintext, config_key):
    """AES加密"""
    if not plaintext:
        return ''
    key = get_aes_key(config_key)
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    # PKCS7填充
    pad_len = 16 - (len(plaintext.encode('utf-8')) % 16)
    padded = plaintext + chr(pad_len) * pad_len
    encrypted = encryptor.update(padded.encode('utf-8')) + encryptor.finalize()
    return base64.b64encode(iv + encrypted).decode('utf-8')


def aes_decrypt(ciphertext, config_key):
    """AES解密"""
    if not ciphertext:
        return ''
    key = get_aes_key(config_key)
    raw = base64.b64decode(ciphertext)
    iv = raw[:16]
    encrypted = raw[16:]
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    decrypted = decryptor.update(encrypted) + decryptor.finalize()
    pad_len = decrypted[-1]
    return decrypted[:-pad_len].decode('utf-8')


def mask_id_card(id_card):
    """身份证号脱敏：显示前6后2"""
    if not id_card or len(id_card) < 8:
        return id_card
    return id_card[:6] + '*' * (len(id_card) - 8) + id_card[-2:]


def mask_mobile(mobile):
    """手机号脱敏：显示前3后4"""
    if not mobile or len(mobile) < 7:
        return mobile
    return mobile[:3] + '****' + mobile[-4:]


def generate_archive_no():
    """生成档案编号：UIMS + 年月日 + 4位随机"""
    date_part = datetime.now().strftime('%Y%m%d')
    rand_part = uuid.uuid4().hex[:4].upper()
    return f'UIMS{date_part}{rand_part}'


def validate_password_strength(password):
    """密码强度校验：≥8位且包含字母和数字"""
    if len(password) < 8:
        return False, '密码长度不低于8位'
    if not re.search(r'\d', password) or not re.search(r'[A-Za-z]', password):
        return False, '密码必须同时包含数字和字母'
    return True, ''


def validate_id_card(id_card):
    """身份证号格式校验"""
    pattern = r'^[1-9]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dXx]$'
    return bool(re.match(pattern, id_card))


def validate_mobile(mobile):
    """手机号格式校验"""
    pattern = r'^1[3-9]\d{9}$'
    return bool(re.match(pattern, mobile))
