import subprocess
from collections import defaultdict
from pymongo import MongoClient
import os
import json
from datetime import datetime
import app.pcap_tool_analyzer.pcap_configuration as pcap_configuration

# ====================== CONFIG ======================
tshark_path = pcap_configuration.TSHARK_PATH

# Folder paths
# input_dir = pcap_configuration.input_dir
# os.makedirs(input_dir, exist_ok=True)
output_dir = pcap_configuration.output_dir
os.makedirs(output_dir, exist_ok=True)

# Temp File path
prefiltered_pcap = pcap_configuration.prefiltered_pcap


# ====================== STAGE 1: FAST PREFILTER ======================
def prefilter_pcap(input_pcap):
    filter_expr = "(s1ap || diameter || gtpv2 || sgsap || gtp || lcsap || lpp || lppa || sbcap) && !(diameter.cmd.code == 280)"
    cmd = [
        tshark_path,
        "-r", input_pcap,
        "-Y", filter_expr,
        "-w", prefiltered_pcap
    ]
    print(f"[Stage 1] Running prefilter: {' '.join(cmd)}")

    try:
        result = subprocess.run(cmd, check=True, capture_output=True, text=True)
        print(result.stdout)
        print(result.stderr)
    except subprocess.CalledProcessError as e:
        error_output = e.stderr or ""
        if "appears to have been cut short" in error_output:
            print("[Stage 1] Warning: Input file appears truncated, but continuing...")
        else:
            print("[Stage 1] Tshark failed with unexpected error:")
            print(error_output)
            raise

    if os.path.exists(prefiltered_pcap) and os.path.getsize(prefiltered_pcap) > 0:
        print(f"[Stage 1] Prefilter complete: {os.path.getsize(prefiltered_pcap)/1e6:.2f} MB")
        return True
    else:
        print("[Stage 1] Prefilter produced no output.")
        return False


# ====================== STAGE 2: FAST FIELD EXTRACTION ======================
def fast_extract_values(imsi):
    print(f"[Stage 2] Fetching details for IMSI {imsi}")

    cmd = [
        tshark_path,
        "-r", prefiltered_pcap,
        "-Y", "(s1ap || diameter || gtpv2 || sgsap || gtp || lcsap || lpp || lppa || sbcap)",
        "-T", "fields",
        "-e", "e212.imsi",
        "-e", "diameter.cmd.code",
        "-e", "diameter.Session-Id",
        "-e", "nas_eps.emm.m_tmsi",
        "-e", "nas_eps.nas_msg_emm_type",
        "-e", "s1ap.m_TMSI",
        "-e", "s1ap.ENB_UE_S1AP_ID",
        "-e", "gtpv2.teid",
        "-e", "gtpv2.message_type",
        "-e", "s1ap.MME_UE_S1AP_ID",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "lcsap.Correlation_ID",
        "-e", "diameter.User-Name",
        "-e", "gtp.message",
        "-e", "gtp.teid",
        "-e", "gtp.teid_cp",
        "-e", "nas_eps.security_header_type",
        "-e", "gtpv2.f_teid_gre_key",
        "-E", "separator=|",
        "-E", "occurrence=a",
        "-E", "aggregator=?"
    ]

    result = subprocess.run(cmd, capture_output=True, text=True)
    output = result.stdout.strip().splitlines()
    # print(output)

    
    def first_nonempty(values):
        if isinstance(values, list):
            for v in values:
                if v.strip():
                    return v.strip()
        elif isinstance(values, str):
            return values.strip()
        return ''

    
    session_ula, session_aia, session_ccr, session_aa = set(), set(), set(), set()
    m_tmsis, mme_ue_s1ap_ids, source_ips = set(), set(), set()
    lcsap_correlationIDs, lcsap_sessionID, s1_ho_cancel_answer = set(), set(), set()
    enb_ids, teid_gre_key, teids = set(), set(), set()
    gtp_teid_val, gtp_teid_cp_val = set(), set()
    IMSI_found = False
    gre_keys_msgType32 = set()
    forward_relocation_msgType133 = set()
    m_tmsi_to_enb_ids = defaultdict(set)
    s1ap_mtmsi_to_enb_ids = defaultdict(set)
    enb_to_ip = defaultdict(set)

    for line in output:
        if not line.strip():
            continue

        fields = line.split('|')
        if not fields:
            continue

        
        imsi_value = fields[0].split('?') if len(fields) > 0 else []
        cmd_code = fields[1].split('?') if len(fields) > 1 else []
        session_id = fields[2].split('?') if len(fields) > 2 else []
        m_tmsi = fields[3].split('?') if len(fields) > 3 else []
        nas_emm_msg_type = fields[4].split('?') if len(fields) > 4 else []
        s1ap_mtmsi = fields[5].split('?') if len(fields) > 5 else []
        enb_id = fields[6].split('?') if len(fields) > 6 else []
        teid_val = fields[7].split('?') if len(fields) > 7 else []
        gtpv2_msg_type = fields[8].split('?') if len(fields) > 8 else []
        mme_ue_s1ap_id = fields[9].split('?') if len(fields) > 9 else []
        source_ip = fields[10].split('?') if len(fields) > 10 else []
        destination_ip = fields[11].split('?') if len(fields) > 11 else []
        lcsap_correlationID = fields[12].split('?') if len(fields) > 12 else []
        diameter_userName = fields[13].split('?') if len(fields) > 13 else []
        gtp_msg_type = fields[14].split('?') if len(fields) > 14 else []
        gtp_teid = fields[15].split('?') if len(fields) > 15 else []
        gtp_teid_cp = fields[16].split('?') if len(fields) > 16 else []
        nas_eps_security_header = fields[17].split('?') if len(fields) > 17 else []
        candidate_fields = fields[18].split('?') if len(fields) > 18 else []


        imsi_value = first_nonempty(imsi_value)
        cmd_code = first_nonempty(cmd_code)
        session_id = first_nonempty(session_id)
        m_tmsi = first_nonempty(m_tmsi)
        nas_emm_msg_type = first_nonempty(nas_emm_msg_type)
        s1ap_mtmsi = first_nonempty(s1ap_mtmsi)
        enb_id = first_nonempty(enb_id)
        teid_val = first_nonempty(teid_val)
        gtpv2_msg_type = first_nonempty(gtpv2_msg_type)
        mme_ue_s1ap_id = first_nonempty(mme_ue_s1ap_id)
        source_ip = first_nonempty(source_ip)
        destination_ip = first_nonempty(destination_ip)
        lcsap_correlationID = first_nonempty(lcsap_correlationID)
        diameter_userName = first_nonempty(diameter_userName)
        gtp_msg_type = first_nonempty(gtp_msg_type)
        gtp_teid = first_nonempty(gtp_teid)
        gtp_teid_cp = first_nonempty(gtp_teid_cp)

        
        if m_tmsi and enb_id:
            m_tmsi_to_enb_ids[m_tmsi].add(enb_id)
        if s1ap_mtmsi and enb_id:
            s1ap_mtmsi_to_enb_ids[s1ap_mtmsi].add(enb_id)

        if enb_id and source_ip:
            enb_to_ip[enb_id].add(source_ip)

        if imsi_value == imsi:
            IMSI_found = True
            if cmd_code == '316':
                session_ula.add(session_id)
            elif cmd_code == '318':
                session_aia.add(session_id)
            elif cmd_code == '272':
                session_ccr.add(session_id)
            elif cmd_code == '271':
                session_aa.add(session_id)
            elif lcsap_correlationID:
                lcsap_correlationIDs.add(lcsap_correlationID)

            if nas_emm_msg_type in ('0x41', '0x56'):
                source_ips.add(source_ip)

            if enb_id and source_ip in source_ips:
                enb_ids.add(enb_id)

            if gtpv2_msg_type == '32':
                gre_keys_msgType32.update([g for g in candidate_fields if g])
            if gtpv2_msg_type == '133':
                forward_relocation_msgType133.update([g for g in candidate_fields if g])
            if gtp_msg_type == '0x35' and gtp_teid_cp:
                gtp_teid_cp_val.add(gtp_teid_cp)

        if cmd_code == '8388620' and diameter_userName == imsi:
            lcsap_sessionID.add(session_id)

        if cmd_code == '317' and diameter_userName == imsi:
            s1_ho_cancel_answer.add(session_id)

        if gtpv2_msg_type == '33' and teid_val in gre_keys_msgType32:
            teid_gre_key.add(teid_val)
            teids.add(teid_val)
            teids.update([g for g in candidate_fields if g])

        if gtp_msg_type == '0x36' and gtp_teid in gtp_teid_cp_val:
            gtp_teid_val.add(gtp_teid)
            if gtp_teid_cp:
                gtp_teid_val.add(gtp_teid_cp)

        if gtpv2_msg_type == '134' and teid_val in forward_relocation_msgType133:
            teid_gre_key.add(teid_val)
            teids.add(teid_val)
            teids.update([g for g in candidate_fields if g])

        if nas_emm_msg_type == '0x42' and enb_id in enb_ids and destination_ip in source_ips:
            if m_tmsi:
                m_tmsis.add(m_tmsi)
                for eid in m_tmsi_to_enb_ids[m_tmsi]:
                    if enb_to_ip[eid] & source_ips:
                        enb_ids.add(eid)
                if mme_ue_s1ap_id:
                    mme_ue_s1ap_ids.add(mme_ue_s1ap_id)

        if '12' in nas_eps_security_header:
            if s1ap_mtmsi and s1ap_mtmsi in m_tmsis:
                for eid in s1ap_mtmsi_to_enb_ids[s1ap_mtmsi]:
                    if enb_to_ip.get(eid) in source_ips:
                        enb_ids.add(eid)

    print(f"[Stage 2] Found (IMSI {imsi}): "
          f"{len(session_ula)} ULA, {len(session_aia)} AIA, "
          f"{len(session_ccr)} CCR, {len(session_aa)} AA sessions | "
          f"{len(m_tmsis)} m-tmsis, {len(mme_ue_s1ap_ids)} MME IDs, {len(source_ips)} Source IPs | "
          f"{len(lcsap_correlationIDs)} LCSAP CorrelationID, {len(lcsap_sessionID)} LCSAP Session IDs, {len(s1_ho_cancel_answer)} S1 HO CancelAnswer Session IDs | "
          f"{len(enb_ids)} eNB IDs | {len(teid_gre_key)} TEID GRE | "
          f"{len(teids)} TEIDs | "
          f"{len(gtp_teid_val)} GTP TEIDs | {len(gtp_teid_cp_val)} GTP TEID Control Plane | ")

    return (
        session_ula, session_aia, session_ccr, session_aa,
        enb_ids, teid_gre_key, teids, m_tmsis, mme_ue_s1ap_ids,
        source_ips, lcsap_correlationIDs, lcsap_sessionID,
        s1_ho_cancel_answer, gtp_teid_val, gtp_teid_cp_val, IMSI_found
    )


# ====================== STAGE 3: FILTER BUILDER ======================
def create_display_filter(imsi, session_ula, session_aia, session_ccr, session_aa, enb_ids, teid_gre_key, teids, m_tmsis, mme_ue_s1ap_ids, source_ips, lcsap_correlationIDs, lcsap_sessionID, s1_ho_cancel_answer, gtp_teid_val, gtp_teid_cp_val):
    filters = []

    if session_ula:
        filters.append(
            "( " +
            " || ".join([f'diameter.Session-Id=="{ula}"' for ula in session_ula]) +
            " )"
        )
    if session_aia:
        filters.append(
            "( " +
            " || ".join([f'diameter.Session-Id=="{aia}"' for aia in session_aia]) +
            " )"
        )
    if session_ccr:
        filters.append(
            "( " +
            " || ".join([f'diameter.Session-Id=="{ccr}"' for ccr in session_ccr]) +
            " )"
        )
    if session_aa:
        filters.append(
            "( " +
            " || ".join([f'diameter.Session-Id=="{aa}"' for aa in session_aa]) +
            " )"
        )
    if enb_ids and source_ips:
        filters.append(
            "( " +
            " || ".join([
                f"(s1ap.ENB_UE_S1AP_ID=={eid} && ip.addr=={source_ip})"
                for eid in enb_ids
                for source_ip in source_ips
            ]) +
            " )"
        )
    if mme_ue_s1ap_ids:
        filters.append(f"( {' || '.join([f's1ap.MME_UE_S1AP_ID=={mme_id}' for mme_id in mme_ue_s1ap_ids])} )")
    if imsi:
        filters.append(f"( e212.imsi=={imsi} )")
    if teid_gre_key:
        filters.append(f"( {' || '.join([f'gtpv2.f_teid_gre_key=={key}' for key in teid_gre_key])} )")
    if teids:
        filters.append(f"( {' || '.join([f'gtpv2.teid=={teid}' for teid in teids])} )")
    if m_tmsis:
        filters.append(f"( {' || '.join([f'nas_eps.emm.m_tmsi=={m_tmsi}' for m_tmsi in m_tmsis])} )")
        filters.append(f"( {' || '.join([f's1ap.m_TMSI=={m_tmsi}' for m_tmsi in m_tmsis])} )")
    if lcsap_correlationIDs:
        filters.append(
            "( " +
            " || ".join([f'lcsap.Correlation_ID=="{cid}"' for cid in lcsap_correlationIDs]) +
            " )"
        )
    if imsi:
        filters.append(f'( diameter.User-Name=="{imsi}" )')
    if lcsap_sessionID:
        filters.append(
            "( " +
            " || ".join([f'diameter.Session-Id=="{sid}"' for sid in lcsap_sessionID]) +
            " )"
        )   
    if s1_ho_cancel_answer:
        filters.append(
            "( " +
            " || ".join([f'diameter.Session-Id=="{sid}"' for sid in s1_ho_cancel_answer]) +
            " )"
        )    
    if gtp_teid_cp_val:
        filters.append(f"( {' || '.join([f'gtp.teid_cp=={key}' for key in gtp_teid_cp_val])} )")
    if gtp_teid_val:
        filters.append(f"( {' || '.join([f'gtp.teid=={teid}' for teid in gtp_teid_val])} )")
    
    final_filter = " || ".join(filters)

    print(f"[Stage 3] Display filter built")
    return final_filter


# ====================== STAGE 4: FINAL FILTERING WITH ERROR HANDLING ======================
def apply_final_filter(input_pcap, imsi, display_filter, pcap_date, pcap_time):
    # date_str = datetime.now().strftime("%Y%m%d_%H%M%S")
    date_str = f"{pcap_date}_{pcap_time}"
    output_file_name = f"generated_{imsi}_{date_str}.pcap"
    output_pcap = os.path.join(output_dir, output_file_name)

    cmd = [
        tshark_path,
        "-r", input_pcap,
        "-Y", display_filter,
        "-w", output_pcap
    ]
    print(f"[Stage 4] Applying final filter...")

    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True)
    except subprocess.CalledProcessError as e:
        error_message = e.stderr or e.stdout or ""
        output_size = os.path.getsize(output_pcap) if os.path.exists(output_pcap) else 0

        if output_size == 0 and "appears to have been cut short" not in error_message:
            return None, json.dumps({"error": "The output PCAP file was created but contains no packets."}), 400, None
        if "appears to have been cut short" in error_message:
            return output_size, json.dumps({
                "status": "success",
                "message": "The PCAP file is likely truncated, but operation completed.",
                "output_file_size_MB": f"{output_size/1e6:.2f}",
                "output_file": output_pcap

            }), 200, output_file_name
        return None, json.dumps({"error": f"TShark error: {error_message}"}), 500, None

    if os.path.exists(output_pcap):
        size = os.path.getsize(output_pcap)
        if size > 0:
            print(f"[Stage 4] Done. Output size: {size/1e6:.2f} MB")
            return size, json.dumps({
                "status": "success",
                "message": "Operation completed successfully.",
                "output_file_size_MB": f"{size/1e6:.2f}",
                "output_file": output_pcap
            }), 200, output_file_name
        else:
            return None, json.dumps({"error": "Filtered PCAP file is empty."}), 400, None


# ====================== STAGE 5: INSERTING DISPLAY FILTER IN DB ======================
def store_display_filter_in_db(output_pcap, display_filter):
    try:
        mongo_uri = pcap_configuration.mongo_uri
        client = MongoClient(mongo_uri)
        db = client["pcap_analyzer"]
        collection_name = os.path.splitext(os.path.basename(output_pcap))[0]
        collection = db[collection_name]
        document = {"Display filter": display_filter}
        result = collection.insert_one(document)
        print(f"[MongoDB] Document inserted into '{collection_name}' with _id: {result.inserted_id}")
        client.close()
        return True
    except Exception as e:
        print(f"[MongoDB] Error inserting display filter: {e}")
        return False


# ====================== MAIN FUNCTION ======================
def final_pcap_generator(input_pcap, imsi, pcap_date, pcap_time):
    if len(imsi) != 15:
        return json.dumps({"error": "Invalid IMSI length"}), 400

    if not prefilter_pcap(input_pcap):
        return json.dumps({"error": "No packets matched initial prefilter."}), 404

    session_ula, session_aia, session_ccr, session_aa, enb_ids, teid_gre_key, teids, m_tmsis, mme_ue_s1ap_ids, source_ips, \
    lcsap_correlationIDs, lcsap_sessionID, s1_ho_cancel_answer, gtp_teid_val, gtp_teid_cp_val, IMSI_found = fast_extract_values(imsi)
    if not IMSI_found:
        return json.dumps({"error": "IMSI not found in capture."}), 404

    display_filter = create_display_filter(imsi, session_ula, session_aia, session_ccr, session_aa, enb_ids, teid_gre_key, teids, m_tmsis,
    mme_ue_s1ap_ids, source_ips, lcsap_correlationIDs, lcsap_sessionID, s1_ho_cancel_answer, gtp_teid_val, gtp_teid_cp_val)
    # print(f"Display Filter : {display_filter}")
    size, response_json, status_code, collection_name = apply_final_filter(input_pcap, imsi, display_filter, pcap_date, pcap_time)
    print(size)
    print(response_json)
    print(status_code)
    print(collection_name)

    if status_code == 200:
        output_pcap = json.loads(response_json).get("output_file")
        store_display_filter_in_db(output_pcap, display_filter)
        try:
            if os.path.exists(prefiltered_pcap):
                os.remove(prefiltered_pcap)
                print(f"[Cleanup] Removed temporary file: {prefiltered_pcap}")
        except Exception as e:
            print(f"[Cleanup] Warning: Could not remove {prefiltered_pcap} - due to {e}")

    # return response_json, display_filter, status_code, collection_name
    return display_filter, collection_name

# Example call
# if __name__ == "__main__":
#     input_pcap = os.path.join(input_dir, "captured_packets_1000IMSIs.pcap")
#     imsi = '404535300000001'
#     result, display_filter, code, collection_name = final_pcap_generator(input_pcap, imsi)
#     # print(collection_name)
#     # print("Display Filter: ", display_filter)
#     print("HTTP Status:", code)
