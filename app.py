from flask import Flask, render_template, redirect, url_for, request, flash, send_file, abort
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, login_user, login_required, logout_user, UserMixin, current_user
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from encryption import encrypt_file, decrypt_file
from io import BytesIO
from models import db, User, File
import os

app = Flask(__name__)
app.secret_key = 'your-secret-key' 
app.config['SQLALCHEMY_DATABASE_URI'] = 'mysql+mysqlconnector://root:@localhost/secure_storage'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
UPLOAD_FOLDER = os.path.join(os.getcwd(), 'uploads')
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
db.init_app(app) 

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# --- Flask-Login user loader ---
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))



# --- Routes ---
@app.route('/')
def home():
    return redirect(url_for('login'))


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        phone = request.form['phone']
        password = request.form['password']
        confirm_password = request.form['confirm_password']
        
        # Check if passwords match
        if password != confirm_password:
            flash("Passwords do not match.")
            return redirect(url_for('register'))
        
        # Check if user already exists
        if User.query.filter_by(username=username).first():
            flash("Username already exists.")
            return redirect(url_for('register'))
        if User.query.filter_by(email=email).first():
            flash("Email already registered.")
            return redirect(url_for('register'))
        
        # Hash password and save user
        hashed_pw = generate_password_hash(password, method='pbkdf2:sha256')
        new_user = User(username=username, email=email, phone=phone, password=hashed_pw)
        db.session.add(new_user)
        db.session.commit()
        flash("Registered successfully! You can now log in.")
        return redirect(url_for('login'))
        
    return render_template('register.html')



@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        user = User.query.filter_by(username=username).first()
        if user and check_password_hash(user.password, password):
            login_user(user)
            return redirect(url_for('dashboard'))
        else:
            flash("Invalid credentials.")
            return redirect(url_for('login'))
    return render_template('login.html')



@app.route('/dashboard')
@login_required
def dashboard():
    user_files = File.query.filter_by(user_id=current_user.id).all()
    return render_template('dashboard.html', files=user_files)


@app.route('/upload', methods=['GET', 'POST'])
@login_required
def upload():
    if request.method == 'POST':
        uploaded_file = request.files.get('file')
        if not uploaded_file or uploaded_file.filename == '':
            flash('No file selected')
            return redirect(request.url)

        filename = secure_filename(uploaded_file.filename)
        file_data = uploaded_file.read()
        encrypted_data = encrypt_file(file_data)

        encrypted_filename = filename + '.enc'
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], encrypted_filename)

        with open(file_path, 'wb') as f:
            f.write(encrypted_data)

        new_file = File(
            filename=filename,
            encrypted_filename=encrypted_filename,
            user_id=current_user.id
        )
        db.session.add(new_file)
        db.session.commit()

        flash('File uploaded and encrypted successfully!')
        return redirect(url_for('dashboard'))

    return render_template('uploads.html')



@app.route('/download/<int:file_id>')
@login_required
def download(file_id):
    file = File.query.filter_by(id=file_id, user_id=current_user.id).first_or_404()
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], file.encrypted_filename)
    with open(file_path, 'rb') as f:
        encrypted_data = f.read()
    decrypted_data = decrypt_file(encrypted_data)

    return send_file(BytesIO(decrypted_data), download_name=file.filename, as_attachment=True)



@app.route('/delete/<int:file_id>', methods=['POST'])
@login_required
def delete_file(file_id):
    file = File.query.filter_by(id=file_id, user_id=current_user.id).first_or_404()

    # Remove file from disk
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], file.encrypted_filename)
    if os.path.exists(file_path):
        os.remove(file_path)
    else:
        # File not found on disk, optionally flash a warning or ignore
        pass

    # Remove record from DB
    db.session.delete(file)
    db.session.commit()

    flash('File deleted successfully.')
    return redirect(url_for('dashboard'))



@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    if request.method == 'POST':
        new_username = request.form.get('username')
        new_email = request.form.get('email')
        current_password = request.form.get('current_password')
        new_password = request.form.get('new_password')
        confirm_password = request.form.get('confirm_password')

        # Check current password before allowing changes
        if not check_password_hash(current_user.password, current_password):
            flash('Current password is incorrect.', 'error')
            return redirect(url_for('profile'))

        # Update username and email
        if new_username:
            current_user.username = new_username
        if new_email:
            current_user.email = new_email

        # Update password if new password is provided and matches confirmation
        if new_password:
            if new_password != confirm_password:
                flash('New passwords do not match.', 'error')
                return redirect(url_for('profile'))
            current_user.password = generate_password_hash(new_password, method='sha256')

        db.session.commit()
        flash('Profile updated successfully!', 'success')
        return redirect(url_for('profile'))

    return render_template('profile.html')


@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash("You have been logged out.")
    return redirect(url_for('login'))



# --- Run ---
if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)