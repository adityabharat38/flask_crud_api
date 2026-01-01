from models import db, User
def create_user(data):
    user = User(name=data["name"])
    db.session.add(user)
    db.session.commit()
    return user


from .routes import main
@main.route("/hello")
def hello():
    return "Hello from services!"
