class Config:
    SECRET_KEY = 'your-secret-key-change-in-production'
    SQLALCHEMY_DATABASE_URI = 'mysql+pymysql://root@localhost/user_management'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
