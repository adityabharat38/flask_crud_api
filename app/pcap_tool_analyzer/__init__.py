from flask import Blueprint

pcap_analyzer_api = Blueprint('pcap_analyzer_api', __name__)

from . import routes
