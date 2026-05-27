import os
import re
from datetime import datetime, timedelta
from functools import wraps

from flask import Flask, request, jsonify, render_template, redirect, url_for, session, flash
from flask_jwt_extended import (
    JWTManager, create_access_token, create_refresh_token,
    jwt_required, get_jwt_identity, get_jwt
)
from werkzeug.utils import secure_filename
from sqlalchemy import func, case, extract

from config import Config
from models import db, User, Minor, OperationLog
from utils import (
    aes_encrypt, aes_decrypt, mask_id_card, mask_mobile,
    generate_archive_no, validate_password_strength,
    validate_id_card, validate_mobile
)

app = Flask(__name__)
app.config.from_object(Config)

db.init_app(app)
jwt = JWTManager(app)

# JWT token黑名单
blacklisted_tokens = set()


@jwt.token_in_blocklist_loader
def check_if_token_revoked(jwt_header, jwt_payload):
    return jwt_payload['jti'] in blacklisted_tokens


def role_required(*allowed_roles):
    """角色权限装饰器"""
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            user_id = get_jwt_identity()
            user = User.query.get(user_id)
            if not user or user.role not in allowed_roles:
                return jsonify({'code': 403, 'msg': '权限不足'}), 403
            return f(*args, **kwargs)
        return decorated
    return decorator


def log_operation(user_id, username, action, target, detail=''):
    """记录操作日志"""
    log = OperationLog(
        user_id=user_id,
        username=username,
        action=action,
        target=target,
        detail=detail,
        ip_address=request.remote_addr
    )
    db.session.add(log)
    db.session.commit()


def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in Config.ALLOWED_EXTENSIONS


# ============ 页面路由 ============

@app.route('/')
def index():
    if 'user_id' not in session:
        return redirect(url_for('login_page'))
    return render_template('dashboard.html')


@app.route('/login')
def login_page():
    return render_template('login.html')


@app.route('/register')
def register_page():
    return render_template('register.html')


@app.route('/minors')
def minors_page():
    if 'user_id' not in session:
        return redirect(url_for('login_page'))
    return render_template('minors.html')


@app.route('/minor/<int:minor_id>')
def minor_detail_page(minor_id):
    if 'user_id' not in session:
        return redirect(url_for('login_page'))
    return render_template('minor_detail.html', minor_id=minor_id)


@app.route('/minor/add')
def minor_add_page():
    if 'user_id' not in session:
        return redirect(url_for('login_page'))
    return render_template('minor_form.html')


@app.route('/minor/edit/<int:minor_id>')
def minor_edit_page(minor_id):
    if 'user_id' not in session:
        return redirect(url_for('login_page'))
    return render_template('minor_form.html', minor_id=minor_id)


@app.route('/users')
def users_page():
    if 'user_id' not in session:
        return redirect(url_for('login_page'))
    return render_template('users.html')


@app.route('/profile')
def profile_page():
    if 'user_id' not in session:
        return redirect(url_for('login_page'))
    return render_template('profile.html')


@app.route('/logs')
def logs_page():
    if 'user_id' not in session:
        return redirect(url_for('login_page'))
    return render_template('logs.html')


# ============ 认证API ============

@app.route('/api/auth/register', methods=['POST'])
def api_register():
    data = request.get_json() or {}
    username = data.get('username', '').strip()
    email = data.get('email', '').strip()
    password = data.get('password', '')

    if not username or not email or not password:
        return jsonify({'code': 400, 'msg': '所有字段都是必填的'}), 400

    valid, msg = validate_password_strength(password)
    if not valid:
        return jsonify({'code': 400, 'msg': msg}), 400

    if User.query.filter_by(username=username).first():
        return jsonify({'code': 400, 'msg': '用户名已存在'}), 400

    if User.query.filter_by(email=email).first():
        return jsonify({'code': 400, 'msg': '邮箱已被注册'}), 400

    user = User(username=username, email=email, role='viewer')
    user.set_password(password)
    db.session.add(user)
    db.session.commit()

    return jsonify({'code': 200, 'msg': '注册成功'})


@app.route('/api/auth/login', methods=['POST'])
def api_login():
    data = request.get_json() or {}
    username = data.get('username', '').strip()
    password = data.get('password', '')

    user = User.query.filter_by(username=username).first()
    if not user or not user.check_password(password):
        return jsonify({'code': 401, 'msg': '用户名或密码错误'}), 401

    if user.status == 0:
        return jsonify({'code': 403, 'msg': '账号已被禁用'}), 403

    user.last_login = datetime.utcnow()
    db.session.commit()

    access_token = create_access_token(identity=str(user.id))
    refresh_token = create_refresh_token(identity=str(user.id))

    log_operation(user.id, user.username, 'login', '系统', '用户登录')

    session['user_id'] = user.id
    session['username'] = user.username
    session['role'] = user.role

    return jsonify({
        'code': 200,
        'msg': '登录成功',
        'data': {
            'access_token': access_token,
            'refresh_token': refresh_token,
            'user': user.to_dict()
        }
    })


@app.route('/api/auth/logout', methods=['POST'])
@jwt_required()
def api_logout():
    jti = get_jwt()['jti']
    blacklisted_tokens.add(jti)
    user_id = get_jwt_identity()
    user = User.query.get(int(user_id))
    if user:
        log_operation(user.id, user.username, 'logout', '系统', '用户退出')
    session.clear()
    return jsonify({'code': 200, 'msg': '已退出登录'})


@app.route('/api/auth/refresh', methods=['POST'])
@jwt_required(refresh=True)
def api_refresh():
    user_id = get_jwt_identity()
    access_token = create_access_token(identity=user_id)
    return jsonify({'code': 200, 'data': {'access_token': access_token}})


# ============ 用户管理API ============

@app.route('/api/users', methods=['GET'])
@jwt_required()
@role_required('super_admin')
def api_get_users():
    users = User.query.order_by(User.created_at.desc()).all()
    return jsonify({'code': 200, 'data': [u.to_dict() for u in users]})


@app.route('/api/users/<int:user_id>/role', methods=['PUT'])
@jwt_required()
@role_required('super_admin')
def api_update_role(user_id):
    data = request.get_json() or {}
    role = data.get('role', '')
    if role not in ('super_admin', 'admin', 'viewer'):
        return jsonify({'code': 400, 'msg': '无效的角色'}), 400

    user = User.query.get_or_404(user_id)
    old_role = user.get_role_name()
    user.role = role
    db.session.commit()

    operator = User.query.get(int(get_jwt_identity()))
    log_operation(operator.id, operator.username, 'update', f'用户:{user.username}',
                  f'角色变更: {old_role} -> {user.get_role_name()}')
    return jsonify({'code': 200, 'msg': '角色更新成功'})


@app.route('/api/users/<int:user_id>/status', methods=['PUT'])
@jwt_required()
@role_required('super_admin')
def api_update_user_status(user_id):
    user = User.query.get_or_404(user_id)
    user.status = 0 if user.status == 1 else 1
    db.session.commit()

    operator = User.query.get(int(get_jwt_identity()))
    status_name = '启用' if user.status == 1 else '禁用'
    log_operation(operator.id, operator.username, 'update', f'用户:{user.username}', f'{status_name}账号')
    return jsonify({'code': 200, 'msg': f'已{status_name}该用户'})


# ============ 个人中心API ============

@app.route('/api/profile', methods=['GET'])
@jwt_required()
def api_get_profile():
    user = User.query.get(int(get_jwt_identity()))
    return jsonify({'code': 200, 'data': user.to_dict()})


@app.route('/api/profile', methods=['PUT'])
@jwt_required()
def api_update_profile():
    user = User.query.get(int(get_jwt_identity()))
    data = request.get_json() or {}

    email = data.get('email', '').strip()
    if email and email != user.email:
        if User.query.filter_by(email=email).first():
            return jsonify({'code': 400, 'msg': '邮箱已被使用'}), 400
        user.email = email

    username = data.get('username', '').strip()
    if username and username != user.username:
        if User.query.filter_by(username=username).first():
            return jsonify({'code': 400, 'msg': '用户名已存在'}), 400
        user.username = username
        session['username'] = username

    db.session.commit()
    return jsonify({'code': 200, 'msg': '信息更新成功', 'data': user.to_dict()})


@app.route('/api/profile/password', methods=['PUT'])
@jwt_required()
def api_change_password():
    user = User.query.get(int(get_jwt_identity()))
    data = request.get_json() or {}

    old_password = data.get('old_password', '')
    new_password = data.get('new_password', '')

    if not user.check_password(old_password):
        return jsonify({'code': 400, 'msg': '旧密码错误'}), 400

    valid, msg = validate_password_strength(new_password)
    if not valid:
        return jsonify({'code': 400, 'msg': msg}), 400

    user.set_password(new_password)
    db.session.commit()

    # 使当前token失效
    jti = get_jwt()['jti']
    blacklisted_tokens.add(jti)
    session.clear()

    return jsonify({'code': 200, 'msg': '密码修改成功，请重新登录'})


# ============ 驾驶舱统计API ============

@app.route('/api/dashboard/statistics', methods=['GET'])
@jwt_required()
def api_dashboard_statistics():
    # 总数
    total = Minor.query.filter_by(status=1).count()

    # 今日新增
    today = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
    today_new = Minor.query.filter(Minor.create_time >= today, Minor.status == 1).count()

    # 本月新增
    month_start = datetime.now().replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    month_new = Minor.query.filter(Minor.create_time >= month_start, Minor.status == 1).count()

    # 性别分布
    gender_stats = db.session.query(
        Minor.gender, func.count(Minor.id)
    ).filter_by(status=1).group_by(Minor.gender).all()
    gender_data = {'male': 0, 'female': 0}
    for g, count in gender_stats:
        if g == 1:
            gender_data['male'] = count
        elif g == 2:
            gender_data['female'] = count

    # 年龄段统计（根据出生日期计算）
    age_groups = {'0-6': 0, '7-12': 0, '13-18': 0}
    minors = Minor.query.filter_by(status=1).with_entities(Minor.birth_date).all()
    now = datetime.now()
    for (bd,) in minors:
        if bd:
            age = now.year - bd.year - ((now.month, now.day) < (bd.month, bd.day))
            if age <= 6:
                age_groups['0-6'] += 1
            elif age <= 12:
                age_groups['7-12'] += 1
            else:
                age_groups['13-18'] += 1

    # 监护人情况统计
    guardian_stats = db.session.query(
        Minor.guardian_relation, func.count(Minor.id)
    ).filter_by(status=1).group_by(Minor.guardian_relation).all()
    guardian_data = {r: c for r, c in guardian_stats}

    # 各乡镇统计
    township_stats = db.session.query(
        Minor.township, func.count(Minor.id)
    ).filter_by(status=1).group_by(Minor.township).all()
    township_data = {t or '未分配': c for t, c in township_stats}

    return jsonify({
        'code': 200,
        'data': {
            'total': total,
            'today_new': today_new,
            'month_new': month_new,
            'gender': gender_data,
            'age_groups': age_groups,
            'guardian': guardian_data,
            'townships': township_data
        }
    })


@app.route('/api/dashboard/township_stats', methods=['GET'])
@jwt_required()
def api_township_statistics():
    """各乡镇详细统计"""
    township_names = ['龙圩镇', '大坡镇', '广平镇', '新地镇']
    result = {}
    for name in township_names:
        q = Minor.query.filter_by(status=1, township=name)
        total = q.count()
        gender = db.session.query(
            Minor.gender, func.count(Minor.id)
        ).filter_by(status=1, township=name).group_by(Minor.gender).all()
        male = sum(c for g, c in gender if g == 1)
        female = sum(c for g, c in gender if g == 2)
        age_groups = {'0-6': 0, '7-12': 0, '13-18': 0}
        now = datetime.now()
        for (bd,) in q.with_entities(Minor.birth_date).all():
            if bd:
                age = now.year - bd.year - ((now.month, now.day) < (bd.month, bd.day))
                if age <= 6:
                    age_groups['0-6'] += 1
                elif age <= 12:
                    age_groups['7-12'] += 1
                else:
                    age_groups['13-18'] += 1
        result[name] = {
            'total': total,
            'male': male,
            'female': female,
            'age_groups': age_groups
        }
    return jsonify({'code': 200, 'data': result})


# ============ 未成年人信息CRUD API ============

@app.route('/api/minors', methods=['GET'])
@jwt_required()
def api_get_minors():
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 15, type=int)
    search = request.args.get('search', '').strip()
    search_type = request.args.get('search_type', 'name')
    township = request.args.get('township', '').strip()

    query = Minor.query.filter_by(status=1)

    if township:
        query = query.filter_by(township=township)

    if search:
        if search_type == 'name':
            query = query.filter(Minor.name.like(f'%{search}%'))
        elif search_type == 'id_card':
            # 精确查询需要加密后匹配——这里简化处理，对加密存储的字段用明文加密后匹配
            encrypted = aes_encrypt(search, Config.AES_KEY)
            query = query.filter(Minor.id_card == encrypted)
        elif search_type == 'guardian_mobile':
            query = query.filter(Minor.guardian_mobile.like(f'%{search}%'))
        elif search_type == 'archive_no':
            query = query.filter(Minor.archive_no == search)

    total = query.count()
    minors = query.order_by(Minor.create_time.desc()).offset((page - 1) * per_page).limit(per_page).all()

    return jsonify({
        'code': 200,
        'data': {
            'list': [m.to_dict(Config.AES_KEY) for m in minors],
            'total': total,
            'page': page,
            'per_page': per_page,
            'pages': (total + per_page - 1) // per_page
        }
    })


@app.route('/api/minors/<int:minor_id>', methods=['GET'])
@jwt_required()
def api_get_minor(minor_id):
    minor = Minor.query.get_or_404(minor_id)
    if minor.status == 0:
        return jsonify({'code': 404, 'msg': '档案不存在'}), 404
    user = User.query.get(int(get_jwt_identity()))
    log_operation(user.id, user.username, 'view', f'档案:{minor.name}', f'查看档案 {minor.archive_no}')
    return jsonify({'code': 200, 'data': minor.to_dict(Config.AES_KEY, mask=False)})


@app.route('/api/minors', methods=['POST'])
@jwt_required()
@role_required('super_admin', 'admin')
def api_create_minor():
    data = request.form.to_dict() if request.form else (request.get_json() or {})

    name = data.get('name', '').strip()
    id_card = data.get('id_card', '').strip()
    gender = int(data.get('gender', 0))
    guardian_name = data.get('guardian_name', '').strip()
    guardian_relation = data.get('guardian_relation', '').strip()
    guardian_mobile = data.get('guardian_mobile', '').strip()

    # 必填校验
    if not all([name, id_card, gender, guardian_name, guardian_relation, guardian_mobile]):
        return jsonify({'code': 400, 'msg': '必填字段不能为空'}), 400

    # 身份证校验
    if not validate_id_card(id_card):
        return jsonify({'code': 400, 'msg': '身份证号格式不正确'}), 400

    # 身份证唯一性
    encrypted_id = aes_encrypt(id_card, Config.AES_KEY)
    existing = Minor.query.filter_by(id_card=encrypted_id, status=1).first()
    if existing:
        return jsonify({'code': 400, 'msg': '该身份证号已存在档案'}), 400

    # 手机号校验
    mobile = data.get('mobile', '').strip()
    if mobile and not validate_mobile(mobile):
        return jsonify({'code': 400, 'msg': '手机号格式不正确'}), 400
    if not validate_mobile(guardian_mobile):
        return jsonify({'code': 400, 'msg': '监护人手机号格式不正确'}), 400

    # 处理照片
    photo_url = ''
    if 'photo' in request.files:
        file = request.files['photo']
        if file and allowed_file(file.filename):
            filename = f"{generate_archive_no()}_{secure_filename(file.filename)}"
            os.makedirs(Config.UPLOAD_FOLDER, exist_ok=True)
            filepath = os.path.join(Config.UPLOAD_FOLDER, filename)
            file.save(filepath)
            photo_url = f'/uploads/{filename}'

    user = User.query.get(int(get_jwt_identity()))

    minor = Minor(
        archive_no=generate_archive_no(),
        name=name,
        id_card=encrypted_id,
        gender=gender,
        birth_date=datetime.strptime(data['birth_date'], '%Y-%m-%d').date() if data.get('birth_date') else None,
        mobile=mobile,
        address=data.get('address', '').strip(),
        prev_school=data.get('prev_school', '').strip(),
        personal_history=data.get('personal_history', '').strip(),
        health_status=data.get('health_status', '').strip(),
        township=data.get('township', '').strip(),
        photo_url=photo_url,
        guardian_name=guardian_name,
        guardian_relation=guardian_relation,
        guardian_mobile=guardian_mobile,
        guardian_id_card=aes_encrypt(data.get('guardian_id_card', '').strip(), Config.AES_KEY) if data.get('guardian_id_card') else '',
        guardian_occupation=data.get('guardian_occupation', '').strip(),
        create_by=user.username
    )
    db.session.add(minor)
    db.session.commit()

    log_operation(user.id, user.username, 'create', f'档案:{name}', f'新增档案 {minor.archive_no}')

    return jsonify({'code': 200, 'msg': '添加成功', 'data': {'id': minor.id, 'archive_no': minor.archive_no}})


@app.route('/api/minors/<int:minor_id>', methods=['PUT'])
@jwt_required()
@role_required('super_admin', 'admin')
def api_update_minor(minor_id):
    minor = Minor.query.get_or_404(minor_id)
    if minor.status == 0:
        return jsonify({'code': 404, 'msg': '档案不存在'}), 404

    data = request.form.to_dict() if request.form else (request.get_json() or {})

    if 'name' in data:
        minor.name = data['name'].strip()
    if 'gender' in data:
        minor.gender = int(data['gender'])
    if 'birth_date' in data and data['birth_date']:
        minor.birth_date = datetime.strptime(data['birth_date'], '%Y-%m-%d').date()
    if 'mobile' in data:
        mobile = data['mobile'].strip()
        if mobile and not validate_mobile(mobile):
            return jsonify({'code': 400, 'msg': '手机号格式不正确'}), 400
        minor.mobile = mobile
    if 'address' in data:
        minor.address = data['address'].strip()
    if 'prev_school' in data:
        minor.prev_school = data['prev_school'].strip()
    if 'personal_history' in data:
        minor.personal_history = data['personal_history'].strip()
    if 'health_status' in data:
        minor.health_status = data['health_status'].strip()
    if 'township' in data:
        minor.township = data['township'].strip()
    if 'guardian_name' in data:
        minor.guardian_name = data['guardian_name'].strip()
    if 'guardian_relation' in data:
        minor.guardian_relation = data['guardian_relation'].strip()
    if 'guardian_mobile' in data:
        guardian_mobile = data['guardian_mobile'].strip()
        if not validate_mobile(guardian_mobile):
            return jsonify({'code': 400, 'msg': '监护人手机号格式不正确'}), 400
        minor.guardian_mobile = guardian_mobile
    if 'guardian_id_card' in data and data['guardian_id_card']:
        minor.guardian_id_card = aes_encrypt(data['guardian_id_card'].strip(), Config.AES_KEY)
    if 'guardian_occupation' in data:
        minor.guardian_occupation = data['guardian_occupation'].strip()

    # 处理照片
    if 'photo' in request.files:
        file = request.files['photo']
        if file and allowed_file(file.filename):
            filename = f"{generate_archive_no()}_{secure_filename(file.filename)}"
            os.makedirs(Config.UPLOAD_FOLDER, exist_ok=True)
            filepath = os.path.join(Config.UPLOAD_FOLDER, filename)
            file.save(filepath)
            minor.photo_url = f'/uploads/{filename}'
    elif 'photo_url' in data:
        minor.photo_url = data['photo_url']

    minor.update_time = datetime.utcnow()
    user = User.query.get(int(get_jwt_identity()))
    db.session.commit()

    log_operation(user.id, user.username, 'update', f'档案:{minor.name}', f'修改档案 {minor.archive_no}')

    return jsonify({'code': 200, 'msg': '修改成功'})


@app.route('/api/minors/<int:minor_id>', methods=['DELETE'])
@jwt_required()
@role_required('super_admin')
def api_delete_minor(minor_id):
    minor = Minor.query.get_or_404(minor_id)
    if minor.status == 0:
        return jsonify({'code': 404, 'msg': '档案不存在'}), 404

    minor.status = 0  # 软删除
    minor.update_time = datetime.utcnow()
    user = User.query.get(int(get_jwt_identity()))
    db.session.commit()

    log_operation(user.id, user.username, 'delete', f'档案:{minor.name}', f'删除档案 {minor.archive_no}')

    return jsonify({'code': 200, 'msg': '删除成功'})


# ============ 操作日志API ============

@app.route('/api/logs', methods=['GET'])
@jwt_required()
def api_get_logs():
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 20, type=int)

    query = OperationLog.query
    total = query.count()
    logs = query.order_by(OperationLog.created_at.desc()).offset((page - 1) * per_page).limit(per_page).all()

    action_map = {
        'login': '登录', 'logout': '退出', 'create': '新增',
        'update': '修改', 'delete': '删除', 'view': '查看'
    }

    return jsonify({
        'code': 200,
        'data': {
            'list': [{
                'id': l.id,
                'username': l.username,
                'action': action_map.get(l.action, l.action),
                'target': l.target or '',
                'detail': l.detail or '',
                'ip_address': l.ip_address or '',
                'created_at': l.created_at.strftime('%Y-%m-%d %H:%M:%S') if l.created_at else ''
            } for l in logs],
            'total': total,
            'page': page,
            'pages': (total + per_page - 1) // per_page
        }
    })


# ============ 静态文件 ============

@app.route('/uploads/<filename>')
def uploaded_file(filename):
    from flask import send_from_directory
    return send_from_directory(Config.UPLOAD_FOLDER, filename)


@app.route('/pic/<filename>')
def pic_file(filename):
    from flask import send_from_directory
    pic_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'PIC')
    return send_from_directory(pic_dir, filename)


# ============ 初始化 ============

with app.app_context():
    db.create_all()
    # 创建默认超级管理员
    if not User.query.filter_by(username='admin').first():
        admin = User(username='admin', email='admin@uims.com', role='super_admin')
        admin.set_password('Admin123')
        db.session.add(admin)
        db.session.commit()
        print('默认管理员账号: admin / Admin123')


if __name__ == '__main__':
    app.run(debug=True, port=5000)
