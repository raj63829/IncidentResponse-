from django.shortcuts import render
from django.template import RequestContext
from django.contrib import messages
from django.http import HttpResponse
import os
from django.core.files.storage import FileSystemStorage
import pymysql
from datetime import date
import numpy as np
import pyshark
import hashlib
import pandas as pd
import seaborn as sns
import matplotlib.pyplot as plt
import io
import base64
from datetime import datetime
import traceback
import asyncio
loop = asyncio.ProactorEventLoop()
asyncio.set_event_loop(loop)

from django.shortcuts import render
from django.http import HttpResponse
import os
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import io
import base64

# keep globals as before
global uname, alertsList

REQUIRED_COLUMNS = [
    "Packet No",
    "Description",
    "Source IP",
    "Destination IP",
    "Source Port",
    "Destination Port",
]

def analyze_csv(csv_file_path):
    """
    Read CSV and return a list of tuples:
    (packet_no, description, src_ip, dst_ip, src_port, dst_port)
    """
    rows = []
    try:
        df = pd.read_csv(csv_file_path)

        # Normalize column names (strip whitespace)
        df.columns = [c.strip() for c in df.columns]

        # Validate presence of required columns
        for col in REQUIRED_COLUMNS:
            if col not in df.columns:
                raise ValueError(f"Missing required column: {col}")

        # Fill NAs with 'none' to match original behavior
        df = df.fillna("none")

        for _, r in df.iterrows():
            packet_no = str(r["Packet No"])
            desc = str(r["Description"])
            src_ip = str(r["Source IP"])
            dst_ip = str(r["Destination IP"])
            src_port = str(r["Source Port"])
            dst_port = str(r["Destination Port"])

            rows.append((packet_no, desc, src_ip, dst_ip, src_port, dst_port))

    except Exception as e:
        # In production you may want to log this properly
        print("analyze_csv error:", e)
    return rows

def analyze_pcap(pcap_file):
    suspicious_packets = []
    try:
        capture = pyshark.FileCapture(pcap_file,eventloop=loop)
        for packet in capture:
            # Check for large packets (potential data exfiltration)
            if hasattr(packet, 'tcp'):
                try:
                    if int(packet.tcp.flags, 16) & 0x02 and not int(packet.tcp.flags, 16) & 0x10:
                        suspicious_packets.append((packet.number, "Unauthorised Access", packet.ip.src, packet.ip.dst, packet.tcp.srcport, packet.tcp.dstport))
                except Exception:
                    pass        
            if int(packet.length) > 1990:
                suspicious_packets.append((packet.number, "DDoS", "none", "none", "none", "none"))
            else:
                suspicious_packets.append((packet.number, "Normal", "none", "none", "none", "none"))
            # Check for unusual protocols or ports
            if 'IP' in packet:
                ip_packet = packet.ip
                if hasattr(packet, 'udp'):
                    if ip_packet.proto == '17' and int(packet.udp.dstport) > 1023:
                        suspicious_packets.append((packet.number, "Hack Attempt", packet.ip.src, packet.ip.dst, packet.udp.srcport, packet.udp.dstport))
                if hasattr(packet, 'proto'):
                    if ip_packet.proto == '6':
                        if int(packet.tcp.dstport) not in [21, 22, 23, 80, 443, 3389]:
                            suspicious_packets.append((packet.number, "Hack Attempt", packet.ip.src, packet.ip.dst, packet.tcp.srcport, packet.tcp.dstport))

            # Check for HTTP traffic with potentially malicious content
            if 'HTTP' in packet:
                http_packet = packet.http
                if hasattr(http_packet, 'file_data'):
                  file_hash = hashlib.sha256(http_packet.file_data.raw_value.encode()).hexdigest()
                  suspicious_packets.append((packet.number, "Virus Attack", packet.ip.src, packet.ip.dst, packet.tcp.srcport, packet.tcp.dstport))        
    except Exception:
        pass
    return suspicious_packets

def AlertAnalysis(request):
    """
    Render a bar chart summarizing alerts in alertsList global.
    """
    if request.method == 'GET':
        global alertsList
        if not alertsList:
            # no data yet
            context = {'data': '<font size="3" color="blue">No alerts to show</font>'}
            return render(request, 'UserScreen.html', context)

        data = []
        for key, value in alertsList.items():
            # keep the old special handling for DDoS
            if key == 'DDoS':
                data.append([key, value * 100])
            else:
                data.append([key, value])

        df = pd.DataFrame(data, columns=['Cyber Alert', 'Detected Count'])

        plt.figure(figsize=(6, 3))
        sns.barplot(data=df, x="Cyber Alert", y="Detected Count")
        plt.title("Different Alerts Analysis Graph")
        plt.xticks(rotation=70)

        buf = io.BytesIO()
        plt.savefig(buf, format='png', bbox_inches='tight')
        img_b64 = base64.b64encode(buf.getvalue()).decode()

        plt.clf()
        plt.cla()

        context = {
            'data': '<font size="3" color="blue">Cyber Attack Analysis Graph</font>',
            'img': img_b64
        }
        return render(request, 'UserScreen.html', context)


def AnalyzeTrafficAction(request):
    """
    Accepts uploaded CSV (form field 't1') and renders a table of rows + updates alertsList.
    """
    if request.method == 'POST':
        global alertsList
        alertsList = {}

        # Save uploaded file
        uploaded = request.FILES.get('t1')
        if not uploaded:
            return render(request, 'UserScreen.html', {'data': '<font color="red">No file uploaded</font>'})

        filename = uploaded.name
        file_path = os.path.join("ResponseApp", "static", filename)
        os.makedirs(os.path.dirname(file_path), exist_ok=True)

        # Overwrite if present
        with open(file_path, "wb") as f:
            f.write(uploaded.read())

        suspicious = analyze_csv(file_path)

        # Build HTML table
        output = '<table border=1 align=center>'
        output += '''
        <tr>
            <th>Packet No</th>
            <th>Description</th>
            <th>Source IP</th>
            <th>Destination IP</th>
            <th>Source Port</th>
            <th>Destination Port</th>
            <th>Status</th>
        </tr>
        '''

        for data in suspicious:
            packet_no, desc, src_ip, dst_ip, src_port, dst_port = data

            # update alert count
            alertsList[desc] = alertsList.get(desc, 0) + 1

            status_color = 'green' if desc.strip().lower() == 'normal' else 'red'
            status_text = 'Access Allowed' if desc.strip().lower() == 'normal' else 'Access Blocked'

            output += f'''
            <tr>
                <td>{packet_no}</td>
                <td>{desc}</td>
                <td>{src_ip}</td>
                <td>{dst_ip}</td>
                <td>{src_port}</td>
                <td>{dst_port}</td>
                <td style="color:{status_color};">{status_text}</td>
            </tr>
            '''

        output += "</table><br><br>"

        return render(request, 'UserScreen.html', {'data': output})         

def DetectionAnalysis(request):
    if request.method == 'GET':
       return render(request, 'DetectionAnalysis.html', {})

def UserLogin(request):
    if request.method == 'GET':
       return render(request, 'UserLogin.html', {})  

def index(request):
    if request.method == 'GET':
       return render(request, 'index.html', {})

def Register(request):
    if request.method == 'GET':
       return render(request, 'Register.html', {})

def UserLoginAction(request):
    if request.method == 'POST':
        global uname
        username = request.POST.get('username', False)
        password = request.POST.get('password', False)
        page = "UserLogin.html"
        status = "Invalid login"
        con = pymysql.connect(host='127.0.0.1',port = 3306,user = 'root', password = '', database = 'incident',charset='utf8')
        with con:
            cur = con.cursor()
            cur.execute("select username,password FROM register")
            rows = cur.fetchall()
            for row in rows:
                if row[0] == username and password == row[1]:
                    uname = username
                    status = "Welcome "+username
                    page = "UserScreen.html"
                    break		
        context= {'data': status}
        return render(request, page, context)

def RegisterAction(request):
    if request.method == 'POST':
        username = request.POST.get('username', False)
        password = request.POST.get('password', False)
        contact = request.POST.get('contact', False)
        email = request.POST.get('email', False)
        address = request.POST.get('address', False)
        output = "none"
        con = pymysql.connect(host='127.0.0.1',port = 3306,user = 'root', password = '', database = 'incident',charset='utf8')
        with con:
            cur = con.cursor()
            cur.execute("select username FROM register")
            rows = cur.fetchall()
            for row in rows:
                if row[0] == username:
                    output = username+" Username already exists"
                    break
        if output == 'none':
            db_connection = pymysql.connect(host='127.0.0.1',port = 3306,user = 'root', password = '', database = 'incident',charset='utf8')
            db_cursor = db_connection.cursor()
            student_sql_query = "INSERT INTO register VALUES('"+username+"','"+password+"','"+contact+"','"+email+"','"+address+"')"
            db_cursor.execute(student_sql_query)
            db_connection.commit()
            print(db_cursor.rowcount, "Record Inserted")
            if db_cursor.rowcount == 1:
                output = 'Signup Process Completed'
        context= {'data':output}
        return render(request, 'Register.html', context)
      
