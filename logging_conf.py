import logging
from logging.config import dictConfig
import logging.handlers
import os
from logging.handlers import TimedRotatingFileHandler
import json
from flask import Flask, g , request
from time import strftime
import datetime

# from run import app
class Curr_env(object):
    logging_folder="."
    if not os.path.exists(logging_folder):
        os.makedirs(logging_folder)
    
class CustomFormatter(logging.Formatter):
		# Override the format method to customize log message formatting
    def format(self, record):
        log_message = f"{record.levelname} - {record.funcName} at line {record.lineno}: {record.getMessage()}"
        return log_message
    
class CustomFormatterWithColor(logging.Formatter):
    grey = "\\x1b[38;21m"
    yellow = "\\x1b[33;21m"
    red = "\\x1b[31;21m"
    bold_red = "\\x1b[31;1m"
    reset = "\\x1b[0m"
    format = " %(asctime)s - %(name)s - %(levelname)s - %(message)s (%(filename)s:%(lineno)d) "

    FORMATS = {
        logging.DEBUG: grey + format + reset,
        logging.INFO: grey + format + reset,
        logging.WARNING: yellow + format + reset,
        logging.ERROR: red + format + reset,
        logging.CRITICAL: bold_red + format + reset
    }

    def format(self, record):
        log_fmt = self.FORMATS.get(record.levelno)
        formatter = logging.Formatter(log_fmt)
        return formatter.format(record)

class FilterWRTMessage(logging.Filter):
            
    def getMessages(self):
        return ["Restarting with stat"]
    
    def filter(self, record):
        message=record.getMessage()
        for x in self.getMessages():
            if x in message:
                return False
        return True
    

def log_request_and_response(app):
    dictConfig(
    {
		    # Specify the logging configuration version
        "version": 1,
        "formatters": {
		        # Define a formatter named 'default'
          "default": {
            "format": "[%(asctime)s] %(levelname)s in %(module)s - %(lineno)d: %(message)s ",
        },
          "console_color_format":{
              "()":CustomFormatterWithColor
              },
          "fileformat":{
              "format":"%(message)s"
          }
        },
        "filters":{
            "msg_filter":{
                "()" : FilterWRTMessage
            }
        },
        "handlers": {
            # Define a console handler configuration
            "console": {
		            # Use StreamHandler to log to stdout
                "class": "logging.StreamHandler",
                "stream": "ext://sys.stdout",
                # Use 'default' formatter for this handler
                "formatter": "default",
            },
            "consoleFileHandler":{
                "class": "logging.handlers.TimedRotatingFileHandler",
            "formatter": "default",
            "filename": "{}/app.log".format(app.config["LOG_DIR"] or "."),
            "backupCount": 5,
            "delay": "True",
            "when":"midnight"
            },
            "fileHandler":{
                "class": "logging.handlers.TimedRotatingFileHandler",
            "formatter": "fileformat",
            "filename": "{}/track_log.log".format(app.config["LOG_DIR"] or "."),
            "filters":["msg_filter"],
            "backupCount": 5,
            "delay": "True",
            "when":"midnight"
            }
        },
        # Configure the root logger
        "root": {
        # Set root logger level to DEBUG
        "level": "{}".format(app.config["LOG_LEVEL"] or "DEBUG"),
        # Attach 'console' handler to the root logger 
        "handlers": ["console","consoleFileHandler"]},
        
        "loggers":{
            "filelogger":{
                "handlers": ["fileHandler"] ,
                "level": "{}".format(app.config["LOG_LEVEL"] or "ERROR"),
                "propagate": False
            }
        }
    }
)

    @app.before_request
    def before_request():
        g.start_time = datetime.datetime.now()
        # print("in before req",g.start_time)

    @app.after_request
    def after_request(response):
    # print("after request")
        g.end_time = datetime.datetime.now()
        duration = g.end_time - g.start_time
        g.username = None
        fileLogger=logging.getLogger("filelogger")
        timestamp = strftime('[%Y-%b-%d %H:%M:%S]')

        skip_log_list = [ '/notify', '/favicon']

        for skip_url in skip_log_list:
            if request.full_path.startswith(skip_url):
                return response
        
        username= userIP= req_type= req_url= req_body= resp_status= resp_body = ''
        
        try:
            username ="user"
        except:
            username = "Unable to fetch Username"
        try:
            userIP = request.remote_addr
        except:
            userIP = "Unable to fetch User IP"
        try:
            req_type = request.method
        except:
            req_type = "Unable to fetch Request-Type"
        try:
            req_url = request.full_path
        except:
            req_url = "Unable to fetch Request Path"
        try:
            req_body = (request.form.to_dict(flat=False))
        except:
            req_body = "Unable to fetch Request Body"
        try:
            resp_status = response.status
        except:
            resp_status = "Unable to fetch Response Status"
        try:
            resp_body = (response.json)
        except:
            resp_body = "Unable to fetch Response Body"

        if username == None:
            try:
                username = req_body["uname"][0]
            except:
                username = None
        
        if username == None:
            return response
        
        try:
            data={
                "timestamp":str(timestamp),
                "username":username,
                "userIP":userIP,
                "reqtype":req_type,
                "url":req_url,
                "req_body":req_body,
                "status":resp_status,
                "resp_body":resp_body,
                "duration":str(duration)
            }
            dataString=json.dumps(data)
            fileLogger.error(dataString)
            # root_logger.error(dataString)
            # logger.error('{"timestamp":"%s","username":"%s","userIP":"%s","type":"%s","url":"%s","req_body":%s,"status":"%s","resp_body":%s,"duration":"%s"}', timestamp, username, userIP, req_type, req_url, req_body, resp_status, resp_body, duration)
        except Exception as e:
            print(e)
            fileLogger.error("Unable to log operation")
            # root_logger.error("Unable to log operation")

        
        return response

def getLogger():
    return logging.getLogger("root") 
