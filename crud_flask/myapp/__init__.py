from flask import Flask
from db import db
from .routes import main, main2
from flask_migrate import Migrate

def create_app():
    app = Flask(__name__)
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///app.db'
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

    # IMPORTANT: bind SQLAlchemy to app
    db.init_app(app)
    migrate = Migrate(app, db)  # <-- this line
    # register blueprints
    app.register_blueprint(main)
    app.register_blueprint(main2)

    # create tables on first run
    with app.app_context():
        db.create_all()

    return app

# from flask import Flask
# # create db object globally
# from flask_sqlalchemy import SQLAlchemy
# from flask_migrate import Migrate

# db = SQLAlchemy()
# migrate = Migrate()

# def create_app():
#     app = Flask(__name__)
#     # db configuration is moved to run.py now
#     # # DB configuration
#     # app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///app.db"
#     # app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

#     # # bind db + migrate to app
#     # db.init_app(app)
#     # migrate.init_app(app, db)
    
#     from .routes import main,main2
#     app.register_blueprint(main)
#     app.register_blueprint(main2)
#     return app

'''
from flask import Blueprint

pcap_analyzer_api = Blueprint('pcap_analyzer_api', __name__)

from . import routes
'''