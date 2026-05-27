import os


class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY', 'uims-secret-key-change-in-production')
    SQLALCHEMY_DATABASE_URI = 'mysql+pymysql://root@localhost/user_management?charset=utf8mb4'
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    JWT_SECRET_KEY = os.environ.get('JWT_SECRET_KEY', 'jwt-secret-key-change-in-production')
    JWT_ACCESS_TOKEN_EXPIRES = 3600  # 1小时
    JWT_REFRESH_TOKEN_EXPIRES = 2592000  # 30天

    AES_KEY = os.environ.get('AES_KEY', 'uims-aes-key-16b')  # 16字节密钥

    UPLOAD_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'uploads')
    MAX_CONTENT_LENGTH = 5 * 1024 * 1024  # 5MB
    ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg'}
