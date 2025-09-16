# api/index.py
from flask import Flask, request, jsonify
from flask_cors import CORS
import os
import psycopg2 # Para PostgreSQL
import bcrypt # Para hash de senhas
import jwt # Para tokens de autenticação
from datetime import datetime, timedelta
from functools import wraps # Para o decorator de login_required

# Carregar variáveis de ambiente localmente (do arquivo .env)
from dotenv import load_dotenv
load_dotenv()

app = Flask(__name__)
CORS(app) # Habilita CORS para permitir requisições de outras origens

# Configurações do JWT
# Usa a chave do .env (ou da Vercel) ou uma padrão insegura se não encontrar
app.config['SECRET_KEY'] = os.getenv('JWT_SECRET_KEY', 'SUPER_SECRETA_PADRAO_NAO_USAR_EM_PRODUCAO')
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(hours=1) # Token expira em 1 hora

# Função para conectar ao banco de dados Supabase (PostgreSQL)
def get_db_connection():
    # Usa a variável de ambiente DATABASE_URL
    conn = psycopg2.connect(os.getenv('DATABASE_URL'))
    return conn

# --- Funções Auxiliares (Autenticação JWT) ---
def create_token(user_id):
    payload = {
        'user_id': user_id,
        'exp': datetime.utcnow() + app.config['JWT_ACCESS_TOKEN_EXPIRES']
    }
    return jwt.encode(payload, app.config['SECRET_KEY'], algorithm='HS256')

def decode_token(token):
    try:
        payload = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
        return payload['user_id']
    except jwt.ExpiredSignatureError:
        return None # Token expirado
    except jwt.InvalidTokenError:
        return None # Token inválido

# Decorator para proteger rotas, exigindo login
def login_required(f):
    @wraps(f) # Importante para que o Flask reconheça os decorators
    def decorated_function(*args, **kwargs):
        token = None
        if 'Authorization' in request.headers:
            token = request.headers['Authorization'].split(" ")[1]

        if not token:
            return jsonify({"error": "Token is missing!"}), 401

        current_user_id = decode_token(token)
        if not current_user_id:
            return jsonify({"error": "Token is invalid or expired!"}), 401

        return f(current_user_id, *args, **kwargs)
    return decorated_function


# --- Rotas da API ---

@app.route('/')
def home():
    return jsonify({"message": "Bem-vindo à API do Todo List (Supabase) Tech!"})

# --- Rotas de Autenticação ---

@app.route('/auth/register', methods=['POST'])
def register():
    data = request.get_json()
    username = data.get('username')
    email = data.get('email')
    password = data.get('password')

    if not username or not email or not password:
        return jsonify({"error": "Missing data"}), 400

    # Criptografa a senha antes de salvar
    hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

    conn = get_db_connection()
    cur = conn.cursor()
    try:
        cur.execute("INSERT INTO users (username, email, password_hash) VALUES (%s, %s, %s) RETURNING id;",
                    (username, email, hashed_password))
        user_id = cur.fetchone()[0] # Pega o ID do usuário recém-criado
        conn.commit()
        return jsonify({"message": "User registered successfully", "user_id": user_id}), 201
    except psycopg2.IntegrityError: # Erro se usuário ou email já existirem
        conn.rollback()
        return jsonify({"error": "Username or email already exists"}), 409
    finally:
        cur.close()
        conn.close()

@app.route('/auth/login', methods=['POST'])
def login():
    data = request.get_json()
    email = data.get('email')
    password = data.get('password')

    if not email or not password:
        return jsonify({"error": "Missing data"}), 400

    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT id, password_hash FROM users WHERE email = %s;", (email,))
    user = cur.fetchone() # user[0] = id, user[1] = password_hash
    cur.close()
    conn.close()

    # Verifica se o usuário existe e se a senha está correta
    if user and bcrypt.checkpw(password.encode('utf-8'), user[1].encode('utf-8')):
        token = create_token(user[0]) # Cria um token JWT
        return jsonify({"access_token": token, "token_type": "bearer"}), 200
    else:
        return jsonify({"error": "Invalid credentials"}), 401

# --- Rotas de Recuperação de Senha (Placeholder para simplicidade) ---
@app.route('/auth/forgot-password', methods=['POST'])
def forgot_password():
    email = request.get_json().get('email')
    if not email:
        return jsonify({"error": "Email is required"}), 400
    # Em um app real: Gerar token, salvar no BD, enviar email ao usuário.
    return jsonify({"message": "If account exists, password reset email sent."}), 200

@app.route('/auth/reset-password', methods=['POST'])
def reset_password():
    data = request.get_json()
    token = data.get('token')
    new_password = data.get('new_password')
    if not token or not new_password:
        return jsonify({"error": "Token and new password are required"}), 400
    # Em um app real: Validar token no BD, atualizar senha do usuário.
    if token == "valid_reset_token": # EXEMPLO: Aqui validaria o token do BD
        return jsonify({"message": "Password reset successfully"}), 200
    else:
        return jsonify({"error": "Invalid or expired reset token"}), 400


# --- Rotas de Tarefas (Protegidas, exigem JWT) ---

@app.route('/todos', methods=['POST'])
@login_required
def create_todo(current_user_id):
    data = request.get_json()
    title = data.get('title')
    description = data.get('description')
    completed = data.get('completed', False) # Padrão é False se não informado

    if not title:
        return jsonify({"error": "Title is required"}), 400

    conn = get_db_connection()
    cur = conn.cursor()
    try:
        cur.execute("INSERT INTO todos (title, description, completed, user_id) VALUES (%s, %s, %s, %s) RETURNING id;",
                    (title, description, completed, current_user_id))
        todo_id = cur.fetchone()[0]
        conn.commit()
        return jsonify({
            "id": todo_id,
            "title": title,
            "description": description,
            "completed": completed,
            "user_id": current_user_id
        }), 201
    finally:
        cur.close()
        conn.close()

@app.route('/todos', methods=['GET'])
@login_required
def get_todos(current_user_id):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT id, title, description, completed FROM todos WHERE user_id = %s ORDER BY created_at DESC;",
                (current_user_id,))
    todos = [{"id": row[0], "title": row[1], "description": row[2], "completed": row[3]} for row in cur.fetchall()]
    cur.close()
    conn.close()
    return jsonify(todos), 200

@app.route('/todos/<int:todo_id>', methods=['GET'])
@login_required
def get_todo(current_user_id, todo_id):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT id, title, description, completed FROM todos WHERE id = %s AND user_id = %s;",
                (todo_id, current_user_id))
    todo = cur.fetchone()
    cur.close()
    conn.close()

    if todo:
        return jsonify({"id": todo[0], "title": todo[1], "description": todo[2], "completed": todo[3]}), 200
    else:
        return jsonify({"error": "Task not found"}), 404

@app.route('/todos/<int:todo_id>', methods=['PUT'])
@login_required
def update_todo(current_user_id, todo_id):
    data = request.get_json()
    # Pega os dados, permitindo que alguns sejam None (não alterados)
    title = data.get('title')
    description = data.get('description')
    completed = data.get('completed') 

    conn = get_db_connection()
    cur = conn.cursor()

    updates = []
    params = []

    if title is not None:
        updates.append("title = %s")
        params.append(title)
    if description is not None:
        updates.append("description = %s")
        params.append(description)
    if completed is not None:
        updates.append("completed = %s")
        params.append(completed)

    if not updates:
        return jsonify({"error": "No data provided for update"}), 400

    # Adiciona a atualização de updated_at para todas as alterações
    updates.append("updated_at = NOW()") 

    # Adiciona os parâmetros para a cláusula WHERE
    params.append(todo_id)
    params.append(current_user_id)

    try:
        cur.execute(f"UPDATE todos SET {', '.join(updates)} WHERE id = %s AND user_id = %s RETURNING id;",
                    tuple(params))
        updated_id = cur.fetchone() # Pega o ID se a atualização foi bem-sucedida
        conn.commit()
        if updated_id:
            return jsonify({"message": "Task updated successfully"}), 200
        else:
            return jsonify({"error": "Task not found or not authorized"}), 404
    finally:
        cur.close()
        conn.close()

@app.route('/todos/<int:todo_id>', methods=['DELETE'])
@login_required
def delete_todo(current_user_id, todo_id):
    conn = get_db_connection()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM todos WHERE id = %s AND user_id = %s RETURNING id;", (todo_id, current_user_id))
        deleted_id = cur.fetchone() # Pega o ID se a exclusão foi bem-sucedida
        conn.commit()
        if deleted_id:
            return jsonify({"message": "Task deleted successfully"}), 200
        else:
            return jsonify({"error": "Task not found or not authorized"}), 404
    finally:
        cur.close()
        conn.close()

# Para rodar a API localmente (opcional, mas bom para testar antes de enviar)
if __name__ == '__main__':
    app.run(debug=True)