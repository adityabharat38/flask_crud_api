# from app.pcap_tool_analyzer.ip_packets_counts
# import SGSAP_MESSAGE_MAP
import config
import os

################################## Mongo DB URI ############################################
mongo_uri = config.MONGO_CLIENT_URI

################################## TSHARK PATH #############################################
TSHARK_PATH = r"/usr/bin/tshark"

################################## pcap_generator CONFIGS ##################################
BASE_DIR = os.path.dirname(__file__)
# input_dir = os.path.join(BASE_DIR, "input_pcap")
output_dir = os.path.join(BASE_DIR, "generated")
summary_dir = os.path.join(BASE_DIR, "summary")

# input_dir = "input_pcap"
# output_dir = "generated"
prefiltered_pcap = "filtered_stage1.pcap"

######################### S1AP || GTPv2 || DIAMETER || SGSAP Configs ############################
S1AP_OUTPUT_JSON = "s1ap_full_output.json"
GTPv2_OUTPUT_JSON = "gtpv2_full_output.json"
DIAMETER_OUTPUT_JSON = "diameter_full_output.json"
SGSAP_OUTPUT_JSON = "sgsap_full_output.json"
LCSAP_OUTPUT_JSON = "lcsap_full_output.json"

##################
S1AP_PROCEDURE_MAP = {
    '17': 'id-S1Setup',
    '11': 'id-downlinkNASTransport',
    '21': 'id-UEContextModification',
    '22': 'id-UECapabilityInfoIndication',
    '13': 'id-uplinkNASTransport',
    '7': 'id-E-RABRelease',
    '12': 'id-initialUEMessage',
    '5': 'id-E-RABSetup',
    '10': 'id-Paging',
    '23': 'id-UEContextRelease',
    '9': 'id-InitialContextSetup',
    '18': 'id-UEContextReleaseRequest',
    '6': 'id-E-RABModify',
    '15': 'id-ErrorIndication',
    '3': 'id-PathSwitchRequest',
    '0': 'id-HandoverPreparation',
    '4': 'id-HandoverCancel',
    '14': 'id-Reset',
    '21': 'id-UEContextModification',
    '1' : 'id-HandoverResourceAllocation',
    '2': 'id-HandoverNotification',
    '44': 'id-downlinkUEAssociatedLPPaTransport',
    '45': 'id-uplinkUEAssociatedLPPaTransport',
    '23': 'id-UEContextRelease'
}
SGSAP_MESSAGE_MAP = {
    '0x0e' : 'SGsAP-ALERT-ACK', 
    '0x0f' : 'SGsAP-ALERT-REJECT', 
    '0x0d' : 'SGsAP-ALERT-REQUEST', 
    '0x07' : 'SGsAP-DOWNLINK-UNITDATA', 
    '0x12' : 'SGsAP-EPS-DETACH-ACK', 
    '0x11' : 'SGsAP-EPS-DETACH-INDICATION', 
    '0x14' : 'SGsAP-IMSI-DETACH-ACK', 
    '0x13' : 'SGsAP-IMSI-DETACH-INDICATION', 
    '0x0a' : 'SGsAP-LOCATION-UPDATE-ACCEPT', 
    '0x0b' : 'SGsAP-LOCATION-UPDATE-REJECT', 
    '0x09' : 'SGsAP-LOCATION-UPDATE-REQUEST', 
    '0x1a' : 'SGsAP-MM-INFORMATION-REQUEST', 
    '0x02' : 'SGsAP-PAGING-REJECT', 
    '0x01' : 'SGsAP-PAGING-REQUEST', 
    '0x1b' : 'SGsAP-RELEASE-REQUEST', 
    '0x06' : 'SGsAP-SERVICE-REQUEST', 
    '0x1d' : 'SGsAP-STATUS', 
    '0x0c' : 'SGsAP-TMSI-REALLOCATION-COMPLETE', 
    '0x10' : 'SGsAP-UE-ACTIVITY-INDICATION', 
    '0x1f' : 'SGsAP-UE-UNREACHABLE', 
    '0x08' : 'SGsAP-UPLINK-UNITDATA'
}
EMM_MESSAGE_MAP = {
    '0x42' : 'Attach accept', 
    '0x49' : 'Tracking area update accept', 
    '0x44' : 'Attach reject', 
    '0x52' : 'Authentication request', 
    '0x64' : 'CS service notification', 
    '0x46' : 'Detach accept', 
    '0x45' : 'Detach request', 
    '0x62' : 'Downlink NAS transport', 
    '0x61' : 'EMM information', 
    '0x55' : 'Identity request', 
    '0x5d' : 'Security mode command', 
    '0x4e' : 'Service reject', 
    '0x4b' : 'Tracking area update reject', 
    '0x41' : 'Attach request', 
    '0x4c' : 'Extended service request', 
    '0x4a' : 'Tracking area update complete', 
    '0x48' : 'Tracking area update request',
    '0x43' : 'Attach complete', 
    '0x5c' : 'Authentication failure', 
    '0x53' : 'Authentication response', 
    '0x60' : 'EMM status', 
    '0x56' : 'Identity response', 
    '0x5e' : 'Security mode complete', 
    '0x5f' : 'Security mode reject', 
    '0x63' : 'Uplink NAS transport',
    '0x68' : 'Downlink generic NAS transport',
    '0x69' : 'Uplink generic NAS transport'
}
ESM_MESSAGE_MAP = {
    '0xc9' : 'Modify EPS bearer context request', 
    '0xcd' : 'Deactivate EPS bearer context request', 
    '0xc5' : 'Activate dedicated EPS bearer context request', 
    '0xc1' : 'Activate default EPS bearer context request', 
    '0xd7' : 'Bearer resource modification reject', 
    '0xd9' : 'ESM information request', 
    '0xd1' : 'PDN connectivity reject', 
    '0xd3' : 'PDN disconnect reject', 
    '0xd0' : 'PDN connectivity request', 
    '0xce' : 'Deactivate EPS bearer context accept', 
    '0xc6' : 'Activate dedicated EPS bearer context accept', 
    '0xc2' : 'Activate default EPS bearer context accept', 
    '0xc3' : 'Activate default EPS bearer context reject', 
    '0xd6' : 'Bearer resource modification request', 
    '0xda' : 'ESM information response', 
    '0xca' : 'Modify EPS bearer context accept', 
    '0xd2' : 'PDN disconnect request'
}
 