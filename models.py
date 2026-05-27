from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime

db = SQLAlchemy()


class User(db.Model):
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), nullable=False, default='viewer')  # super_admin / admin / viewer
    status = db.Column(db.SmallInteger, default=1)  # 1正常 0禁用
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_login = db.Column(db.DateTime)

    def set_password(self, password):
        from werkzeug.security import generate_password_hash
        self.password_hash = generate_password_hash(password, method='pbkdf2:sha256')

    def check_password(self, password):
        from werkzeug.security import check_password_hash
        return check_password_hash(self.password_hash, password)

    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'role': self.role,
            'role_name': self.get_role_name(),
            'status': self.status,
            'created_at': self.created_at.strftime('%Y-%m-%d %H:%M:%S') if self.created_at else None,
            'last_login': self.last_login.strftime('%Y-%m-%d %H:%M:%S') if self.last_login else None,
        }

    def get_role_name(self):
        mapping = {'super_admin': '超级管理员', 'admin': '业务管理员', 'viewer': '仅查询用户'}
        return mapping.get(self.role, '未知')


class Minor(db.Model):
    __tablename__ = 'minors'

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    archive_no = db.Column(db.String(32), unique=True, nullable=False, index=True)
    name = db.Column(db.String(50), nullable=False, index=True)
    id_card = db.Column(db.String(256), unique=True, nullable=False)  # AES加密存储
    gender = db.Column(db.SmallInteger, nullable=False)  # 1男 2女
    birth_date = db.Column(db.Date, index=True)
    mobile = db.Column(db.String(11))
    address = db.Column(db.String(200))
    prev_school = db.Column(db.String(200))
    personal_history = db.Column(db.Text)
    health_status = db.Column(db.Text)
    township = db.Column(db.String(20), index=True)  # 所属乡镇
    photo_url = db.Column(db.String(255))
    guardian_name = db.Column(db.String(50), nullable=False, index=True)
    guardian_relation = db.Column(db.String(20), nullable=False)
    guardian_mobile = db.Column(db.String(11), nullable=False, index=True)
    guardian_id_card = db.Column(db.String(256))  # AES加密
    guardian_occupation = db.Column(db.String(50))
    status = db.Column(db.SmallInteger, default=1, index=True)  # 1正常 0软删除
    create_by = db.Column(db.String(50))
    create_time = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    update_time = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def to_dict(self, aes_key=None, mask=True):
        from utils import aes_decrypt, mask_id_card, mask_mobile
        id_card_display = ''
        guardian_id_card_display = ''
        if self.id_card and aes_key:
            decrypted = aes_decrypt(self.id_card, aes_key)
            id_card_display = mask_id_card(decrypted) if mask else decrypted
        if self.guardian_id_card and aes_key:
            decrypted = aes_decrypt(self.guardian_id_card, aes_key)
            guardian_id_card_display = mask_id_card(decrypted) if mask else decrypted
        return {
            'id': self.id,
            'archive_no': self.archive_no,
            'name': self.name,
            'id_card': id_card_display,
            'gender': self.gender,
            'gender_name': '男' if self.gender == 1 else '女',
            'birth_date': self.birth_date.strftime('%Y-%m-%d') if self.birth_date else '',
            'mobile': mask_mobile(self.mobile) if mask and self.mobile else self.mobile or '',
            'address': self.address or '',
            'prev_school': self.prev_school or '',
            'personal_history': self.personal_history or '',
            'health_status': self.health_status or '',
            'photo_url': self.photo_url or '',
            'township': self.township or '',
            'guardian_name': self.guardian_name,
            'guardian_relation': self.guardian_relation,
            'guardian_mobile': mask_mobile(self.guardian_mobile) if mask and self.guardian_mobile else self.guardian_mobile,
            'guardian_id_card': guardian_id_card_display,
            'guardian_occupation': self.guardian_occupation or '',
            'status': self.status,
            'create_by': self.create_by or '',
            'create_time': self.create_time.strftime('%Y-%m-%d %H:%M:%S') if self.create_time else '',
            'update_time': self.update_time.strftime('%Y-%m-%d %H:%M:%S') if self.update_time else '',
        }


class OperationLog(db.Model):
    __tablename__ = 'operation_logs'

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(db.Integer, index=True)
    username = db.Column(db.String(80))
    action = db.Column(db.String(50))  # login / logout / create / update / delete / view
    target = db.Column(db.String(100))  # 操作对象描述
    detail = db.Column(db.Text)
    ip_address = db.Column(db.String(50))
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
