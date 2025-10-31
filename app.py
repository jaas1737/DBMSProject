# app.py
from flask import Flask, render_template, request, redirect, url_for, session, flash
import mysql.connector
from mysql.connector import pooling
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import os
from functools import wraps

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "change_this_secret_key")  # change before deploying

# ----------------------- MySQL Config -----------------------
dbconfig = {
    "user": "root",
    "password": "12345",  # <--- your MySQL password
    "host": "127.0.0.1",
    "database": "electricity_db",
    "raise_on_warnings": True,
    "autocommit": True
}

cnxpool = pooling.MySQLConnectionPool(pool_name="mypool", pool_size=5, **dbconfig)

def get_conn():
    return cnxpool.get_connection()

# ----------------------- Auth Decorator -----------------------
def login_required(role=None):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if 'user_id' not in session:
                flash("Please login first.", "warning")
                return redirect(url_for('login'))
            if role and session.get('role') != role:
                flash("Access denied.", "danger")
                return redirect(url_for('index'))
            return f(*args, **kwargs)
        return decorated
    return decorator

# ----------------------- Routes -----------------------

@app.route('/')
def index():
    if 'user_id' in session:
        if session.get('role') == 'admin':
            return redirect(url_for('admin_dashboard'))
        return redirect(url_for('user_dashboard'))
    return render_template('index.html')

@app.route('/register', methods=['GET','POST'])
def register():
    if request.method == 'POST':
        name = request.form.get('name','').strip()
        email = request.form.get('email','').strip().lower()
        password = request.form.get('password','')

        if not (name and email and password):
            flash("Please complete all fields.", "warning")
            return redirect(url_for('register'))

        pw_hash = generate_password_hash(password)

        conn = get_conn()
        cursor = conn.cursor()
        try:
            # Default all new registrations to role='user'
            cursor.execute(
                "INSERT INTO users (name, email, password_hash, role) VALUES (%s,%s,%s,%s)",
                (name, email, pw_hash, "user")
            )
            flash("Registration successful! Please login.", "success")
            return redirect(url_for('login'))
        except mysql.connector.errors.IntegrityError:
            flash("Email already registered.", "danger")
            return redirect(url_for('register'))
        finally:
            cursor.close()
            conn.close()

    return render_template('register.html')

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email','').strip().lower()
        password = request.form.get('password','')

        conn = get_conn()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT * FROM users WHERE email=%s", (email,))
        user = cursor.fetchone()
        cursor.close()
        conn.close()

        if user and check_password_hash(user['password_hash'], password):
            session['user_id'] = user['id']
            session['name'] = user['name']
            session['role'] = user['role']
            flash("Logged in successfully!", "success")
            if user['role'] == 'admin':
                return redirect(url_for('admin_dashboard'))
            else:
                return redirect(url_for('user_dashboard'))
        else:
            flash("Invalid email or password.", "danger")
            return redirect(url_for('login'))

    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    flash("Logged out.", "info")
    return redirect(url_for('index'))

# ----------------------- Admin Section -----------------------

@app.route('/admin')
@login_required(role='admin')
def admin_dashboard():
    conn = get_conn()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT id, name, email, role, created_at FROM users ORDER BY created_at DESC")
    users = cursor.fetchall()
    cursor.close()
    conn.close()
    return render_template('admin_dashboard.html', users=users)

@app.route('/admin/create_bill', methods=['GET','POST'])
@login_required(role='admin')
def create_bill():
    conn = get_conn()
    cursor = conn.cursor(dictionary=True)
    if request.method == 'POST':
        user_id = request.form.get('user_id')
        amount = request.form.get('amount')
        due_date = request.form.get('due_date')
        try:
            cursor.execute("INSERT INTO bills (user_id, amount, due_date) VALUES (%s,%s,%s)",
                           (user_id, amount, due_date))
            flash("Bill created successfully.", "success")
            return redirect(url_for('admin_dashboard'))
        except Exception as e:
            flash("Error creating bill: " + str(e), "danger")
    cursor.execute("SELECT id, name, email FROM users WHERE role='user'")
    users = cursor.fetchall()
    cursor.close()
    conn.close()
    return render_template('create_bill.html', users=users)

@app.route('/admin/bills')
@login_required(role='admin')
def admin_bills():
    conn = get_conn()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("""
        SELECT b.id, b.amount, b.due_date, b.status, b.created_at, u.name, u.email
        FROM bills b JOIN users u ON b.user_id = u.id
        ORDER BY b.created_at DESC
    """)
    bills = cursor.fetchall()
    cursor.close()
    conn.close()
    return render_template('admin_bills.html', bills=bills)

# ----------------------- User Section -----------------------

@app.route('/user')
@login_required(role='user')
def user_dashboard():
    uid = session['user_id']
    conn = get_conn()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT * FROM bills WHERE user_id=%s ORDER BY due_date", (uid,))
    bills = cursor.fetchall()
    cursor.close()
    conn.close()
    return render_template('user_dashboard.html', bills=bills)

@app.route('/user/pay/<int:bill_id>', methods=['POST'])
@login_required(role='user')
def pay_bill(bill_id):
    uid = session['user_id']
    conn = get_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT user_id, status FROM bills WHERE id=%s", (bill_id,))
    row = cursor.fetchone()
    if not row:
        flash("Bill not found.", "danger")
    elif row[0] != uid:
        flash("Access denied.", "danger")
    else:
        cursor.execute("UPDATE bills SET status='paid' WHERE id=%s", (bill_id,))
        flash("Bill marked as paid.", "success")
    cursor.close()
    conn.close()
    return redirect(url_for('user_dashboard'))

# ----------------------- Admin Safety Setup -----------------------

def ensure_admin():
    """Create a default admin only once if none exists."""
    conn = get_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM users WHERE role='admin'")
    count = cursor.fetchone()[0]
    if count == 0:
        pw = "admin123"
        pw_hash = generate_password_hash(pw)
        cursor.execute("INSERT INTO users (name, email, password_hash, role) VALUES (%s,%s,%s,%s)",
                       ("Administrator", "admin@example.com", pw_hash, "admin"))
        print("\n✅ Created default admin:")
        print("   Email: admin@example.com")
        print("   Password: admin123 (Please change immediately)\n")
    cursor.close()
    conn.close()

if __name__ == '__main__':
    ensure_admin()
    app.run(debug=True, host='0.0.0.0', port=5000)
