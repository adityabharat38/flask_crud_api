from flask import Flask, jsonify
from flask_cors import CORS
from logging_conf import log_request_and_response, getLogger
from logging import getLogger
import config
import time

from flask_login import LoginManager

from pymongo import mongo_client
from flask_jwt_extended import JWTManager
from bson import ObjectId
from flask_caching import Cache
from datetime import timedelta, datetime
console_logger=getLogger() # call function to get logger



db=None
jwt = JWTManager()
cache=Cache()

try:
    client = mongo_client.MongoClient(config.MONGO_CLIENT_URI)
    print(' Connected to MongoDB...')
    db = client["UserCredentials"]
except Exception as e:
        print(f"Error: {e}")



def create_app():
    app = Flask(__name__)
    app.config.from_object(config)
    # app.testing = config.TESTING
    app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(hours=1)
    app.config["JWT_REFRESH_TOKEN_EXPIRES"] = timedelta(days=30)
    # db.init_app(app)
    jwt.init_app(app)

    cache.init_app(app)
    
    from .pcap_tool_analyzer import pcap_analyzer_api as pcap_analyzer_blueprint
    app.register_blueprint(pcap_analyzer_blueprint, url_prefix="/pcap_analyzer")

    log_request_and_response(app)
    CORS(app)

    
    return app

@jwt.user_identity_loader
def user_identity_lookup(user_id):
    return user_id

@jwt.user_lookup_loader
def user_lookup_callback(_jwt_header, jwt_data):
    identity = jwt_data["sub"]
    user=db.users.find_one({"_id":ObjectId(identity)})
    user["_id"]=str(user["_id"])
    return user

@jwt.expired_token_loader
def expired_token_callback(jwt_header, jwt_data):
    return jsonify({"message": "Token has expired", "error": "token_expired"}), 401

@jwt.invalid_token_loader
def invalid_token_callback(error):
    return (
        jsonify(
            {"message": "Signature verification failed", "error": "invalid_token"}
        ),
        401,
    )

@jwt.unauthorized_loader
def missing_token_callback(error):
    return (
        jsonify(
            {
                "message": "Request doesnt contain valid token",
                "error": "authorization_header",
            }
        ),
        401,
    )
