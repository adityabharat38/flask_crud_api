from myapp import create_app
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate

app = create_app()

if __name__ == "__main__":
    app.run(debug=True)
    # app.run(host="0.0.0.0", port=5000, debug=True)

app = Flask(__name__)

# SQLite DB (file on disk)
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///app.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)
migrate = Migrate(app, db)

# from routes import main, main2
# app.register_blueprint(main)
# app.register_blueprint(main2)

# if __name__ == "__main__":
#     app.run(debug=True)
