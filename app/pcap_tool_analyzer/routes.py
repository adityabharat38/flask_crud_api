from flask import jsonify, request, send_file, Response
from pymongo import MongoClient
from .pcap_generator import *
from .pcap_configuration import *
import os, sys, io, datetime, re
from werkzeug.utils import secure_filename
from . import pcap_analyzer_api

# app = Flask(__name__)

# input_dir = pcap_configuration.input_dir
# os.makedirs(input_dir, exist_ok=True)

##############################################################################
@pcap_analyzer_api.route('/hello')
def hello():
    return "Hello from PCAP Tool Analyzer!"

@pcap_analyzer_api.route('/pcap_packet_dissector', methods=['GET', 'POST'])
# @pcap_analyzer_api.route('/pcap_packet_dissector')
def pcap_packet_dissector():
    try:
        TEMP_DIR = os.path.join(pcap_configuration.BASE_DIR, "temp_pcap")
        os.makedirs(TEMP_DIR, exist_ok=True)
        uploaded_file = request.files.get("pcap_file")
        if not uploaded_file:
            return jsonify({"error": "Missing 'pcap_file' in form-data"}), 400

        # Secure the filename from user
        uploaded_name = secure_filename(uploaded_file.filename)
        input_pcap = os.path.join(TEMP_DIR, uploaded_name)

        # Save to temp path
        uploaded_file.save(input_pcap)

        # -------- Get IMSI from form-data --------
        imsi = request.form.get("imsi")
        if not imsi:
            return jsonify({"error": "Missing 'imsi' in form-data"}), 400

        now = datetime.datetime.now()
        pcap_date = now.strftime("%Y%m%d")
        pcap_time = now.strftime("%H%M%S")

        # Step 1: Run the pcap_generator function
        display_filter, pcap_file_name = final_pcap_generator(input_pcap, imsi, pcap_date, pcap_time)
        print(f"pcap_file_name == {pcap_file_name}")
        # Step 2: Run the final protocol-specific extractors
        

        if os.path.exists(input_pcap):
            os.remove(input_pcap)
        if os.path.exists(TEMP_DIR) and not os.listdir(TEMP_DIR):
            os.rmdir(TEMP_DIR)

        return jsonify({
            "filename" : f"generated_{imsi}_{pcap_date}_{pcap_time}",
            "status": "successfully generated PCAP and packets are stored in DB"
        }), 200

    except Exception as e:
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500