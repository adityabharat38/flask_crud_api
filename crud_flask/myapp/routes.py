import jwt
from datetime import datetime, timedelta
from flask import request, jsonify
SECRET_KEY = "super-secret-key"  # env var later
from flask import Blueprint
from flask import Blueprint, request, jsonify
# importing user class from local db sqlalchemy models file
from .models import User
import jwt
from datetime import datetime, timedelta
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from bson.objectid import ObjectId
# main is the name of the blueprint used in __init__.py we can name it anything
main = Blueprint("main", __name__)
# if we want to use another blueprint we can create another file and import it here 
main2 = Blueprint("main2", __name__)
# we can create multiple blueprints in the same file , but it's better to keep them separate for clarity.
# Here we define routes for the main blueprint and main2 blueprint

from flask import Blueprint, request, jsonify
from . import db

main = Blueprint("main", __name__)
main2 = Blueprint("main2", __name__)

# ----------------
# Simple test routes
# ----------------
@main.route("/")
def home():
    return "Home"

@main.route("/laugh")
def laugh():
    return "hahahahha"

@main.route("/greet/<name>")
def greet(name):
    return f"Hello, {name}!"

@main2.route("/farewell/<name>")
def farewell(name):
    return f"Goodbye, {name}!"


# ----------------
# CRUD APIs for User
# ----------------

# CREATE user
@main2.route("/create_users", methods=["POST"])
def create_user():
    data = request.json
    if not data or "name" not in data:
        return jsonify({"error": "Name is required"}), 400

    # user = User(name=data["name"])
    user = User()
    user.name = data["name"]
    # Optional email
    email = data.get("email")
    if email:
        user.email = email

    db.session.add(user)
    db.session.commit()

    return jsonify({"id": user.id, "name": user.name, "email": user.email if email else None}), 201


# READ all users
@main2.route("/get_users", methods=["GET"])
def get_users():
    users = User.query.all()
    result = []
    for u in users:
        result.append({"id": u.id, "name": u.name, "email": u.email})
    print("all present users :", result)
    return jsonify(result)

# READ single user
@main2.route("/get_users/<int:user_id>", methods=["GET"])
def get_user(user_id):
    user = User.query.get(user_id)
    if not user:
        return jsonify({"error": "User not found"}), 404

    return jsonify({"id": user.id, "name": user.name, "email": user.email})

# UPDATE user
@main2.route("/update_users/<int:id>", methods=["PUT", "PATCH"])
def update_user(id):
    user = User.query.get(id)
    if not user:
        return jsonify({"error": "User not found"}), 404

    data = request.json
    if "name" in data:
        user.name = data["name"]
    if "email" in data:
        user.email = data["email"]

    db.session.commit()

    return jsonify({"id": user.id, "name": user.name, "email": user.email})


# DELETE user
@main2.route("/delete_users/<int:id>", methods=["DELETE"])
def delete_user(id):
    user = User.query.get(id)
    if not user:
        return jsonify({"error": "User not found"}), 404

    db.session.delete(user)
    db.session.commit()

    return jsonify({"message": "User deleted"})

# @main.route("/")
# def home():
#     return "Home"

# @main.route("/laugh")
# def laugh():
#     return "hahahahha"

# @main.route("/greet/<name>")
# def greet(name):
#     return f"Hello, {name}!"

# @main2.route("/farewell/<name>")
# def farewell(name):
#     return f"Goodbye, {name}!"

# from flask import jsonify, request, send_file, Response
# from db import db
# # creating a crud api now 
# # create api , create api

# @main2.route("/test_create", methods=["POST"])
# def create_user():
#     data = request.json
#     user = User(name=data["name"])
#     email = data.get("email")
#     if email:
#         user.email = email
#     db.session.add(email)
#     db.session.add(user)
#     db.session.commit()

#     return jsonify({"id": user.id, "name": user.name})

# @main2.route("/create", methods=["POST"])
# def create_user():
#     data = request.json

#     if not data or "name" not in data:
#         return jsonify({"error": "Name is required"}), 400

#     user = {"name": data["name"]}
#     result = db.users.insert_one(user)

#     user["_id"] = str(result.inserted_id)
#     return jsonify(user), 201

# # curl -X POST http://localhost:5000/create -H "Content-Type: application/json" -d '{"name": "Aman"}'

# # read api
# @main2.route("/get", methods=["GET"])
# def get_users():
#     users = list(db.users.find({}, {"name": 1}))

#     for user in users:
#         user["_id"] = str(user["_id"])

#     return jsonify(users)

# # update api
# @main2.route("/users/<id>", methods=["PUT", "PATCH"])
# def update_user(id):
#     try:
#         obj_id = ObjectId(id)
#     except:
#         return jsonify({"error": "Invalid id"}), 400

#     data = request.json
#     if "name" not in data:
#         return jsonify({"error": "name required"}), 400

#     result = db.users.update_one(
#         {"_id": obj_id},
#         {"$set": {"name": data["name"]}}
#     )

#     if result.matched_count == 0:
#         return jsonify({"error": "user not found"}), 404

#     user = db.users.find_one({"_id": obj_id})
#     user["_id"] = str(user["_id"])

#     return jsonify(user)



# # delete api
# @main2.route("/users/<id>", methods=["DELETE"])
# def delete_user(id):
#     try:
#         obj_id = ObjectId(id)
#     except:
#         return jsonify({"error": "Invalid id"}), 400

#     result = db.users.delete_one({"_id": obj_id})

#     if result.deleted_count == 0:
#         return jsonify({"error": "user not found"}), 404

#     return jsonify({"message": "user deleted"})

# @main2.route('/delete', methods=['DELETE'])
# def delete_user():
#     pass

# jwt helpers
# def generate_token(user_id):
#     payload = {
#         "user_id": user_id,
#         "exp": datetime.utcnow() + timedelta(hours=1)
#     }
#     return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


# def decode_token(token):
#     try:
#         return jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
#     except jwt.ExpiredSignatureError:
#         return None
#     except jwt.InvalidTokenError:
#         return None

# def login_required(f):
#     @wraps(f)
#     def wrapper(*args, **kwargs):
#         auth_header = request.headers.get("Authorization")

#         if not auth_header:
#             return jsonify({"error": "token missing"}), 401

#         try:
#             token = auth_header.split(" ")[1]
#         except IndexError:
#             return jsonify({"error": "invalid token format"}), 401

#         payload = decode_token(token)
#         if not payload:
#             return jsonify({"error": "invalid or expired token"}), 401

#         user_id = payload["user_id"]
#         user = USERS.get(user_id)

#         if not user:
#             return jsonify({"error": "user not found"}), 404

#         request.user = user   # attach user to request
#         return f(*args, **kwargs)

#     return wrapper


# @main2.route('/users', methods=['POST'])
# def create_user():
#     global user_id_counter

#     data = request.json
#     if not data or "username" not in data or "password" not in data:
#         return jsonify({"error": "username and password required"}), 400

#     hashed_password = generate_password_hash(data["password"])

#     user = {
#         "id": user_id_counter,
#         "username": data["username"],
#         "password": hashed_password,
#         "name": data.get("name", "")
#     }

#     USERS[user_id_counter] = user
#     user_id_counter += 1

#     token = generate_token(user["id"])

#     return jsonify({
#         "user": {
#             "id": user["id"],
#             "username": user["username"],
#             "name": user["name"]
#         },
#         "token": token
#     }), 201


# @main2.route('/login', methods=['POST'])
# def login():
#     data = request.json
#     if not data or "username" not in data or "password" not in data:
#         return jsonify({"error": "username and password required"}), 400

#     user = None
#     for u in USERS.values():
#         if u["username"] == data["username"]:
#             user = u
#             break

#     if not user or not check_password_hash(user["password"], data["password"]):
#         return jsonify({"error": "invalid credentials"}), 401

#     token = generate_token(user["id"])

#     return jsonify({"token": token}), 200

# @main2.route('/users/me', methods=['PUT'])
# @login_required
# def update_me():
#     data = request.json
#     if not data or "name" not in data:
#         return jsonify({"error": "name required"}), 400

#     request.user["name"] = data["name"]
#     return jsonify(request.user), 200

# @main2.route('/users/me', methods=['GET'])
# @login_required
# def get_me():
#     return jsonify(request.user), 200
