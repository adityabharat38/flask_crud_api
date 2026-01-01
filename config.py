import os

LOG_LEVEL =  "ERROR"

    # File Logging Setup
# MONGO_CLIENT_URI="mongodb://10.254.2.45:27017/"
MONGO_CLIENT_URI = os.getenv("MONGO_URI", "mongodb://10.254.2.45:27017")
LOG_DIR = "log"

CACHE_TYPE="simple"
CACHE_DEFAULT_TIMEOUT =3600 # Set the default cache timeout in seconds
CACHE_KEY_PREFIX ="myapp_"
SECRET_KEY= "hg73Betgeqaj7AQVistS73BjkPlkTgq1"
# SQLALCHEMY_DATABASE_URI='sqlite:///db.sqlite'
JWT_SECRET_KEY="(cc~#/f~]B34b,.$3q8.&ReLxxfuX}=?"
TESTING = False
