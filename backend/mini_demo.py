from flask import Flask, render_template_string, redirect, jsonify

app = Flask(__name__)

# Dashboard HTML
DASHBOARD = '''
<!DOCTYPE html>
<html>
<head>
    <title>AutoGuardian Dashboard</title>
    <style>
        body { font-family: Arial; margin: 40px; background: #f5f5f5; }
        .header { background: #2c3e50; color: white; padding: 30px; border-radius: 10px; }
        .azure-box { background: white; padding: 30px; border-radius: 10px; margin: 30px 0; border-left: 5px solid #0078d4; }
        .scan-btn { background: #e74c3c; color: white; padding: 15px 30px; text-decoration: none; border-radius: 5px; font-weight: bold; }
        .scan-btn:hover { background: #c0392b; }
    </style>
</head>
<body>
    <div class="header">
        <h1>🛡️ AutoGuardian Security Dashboard</h1>
        <p>Welcome to cloud security management</p>
    </div>
    
    <div class="azure-box">
        <h2 style="color: #0078d4;">AZURE CLOUD <span style="background: yellow; color: black; padding: 5px 10px; border-radius: 10px; font-size: 12px;">READY</span></h2>
        <p>Resources: 0 | Alerts: 0 | Compliance: 0%</p>
        <a href="/cloud/discover" class="scan-btn">🚀 SCAN AZURE</a>
    </div>
</body>
</html>
'''

# Scan page HTML
SCAN_PAGE = '''
<!DOCTYPE html>
<html>
<head>
    <title>Azure Scan</title>
    <style>
        body { font-family: Arial; padding: 40px; text-align: center; }
        .big-btn { background: #e74c3c; color: white; padding: 20px 40px; font-size: 20px; border: none; border-radius: 10px; cursor: pointer; }
    </style>
</head>
<body>
    <h1>🔍 Azure Cloud Discovery</h1>
    <p>Click to scan your Azure resources</p>
    <button class="big-btn" onclick="startScan()">🚀 START SCAN</button>
    <p><a href="/dashboard">← Back</a></p>
    
    <div id="result" style="display:none; margin-top: 30px; padding: 20px; background: #d4edda; border-radius: 10px;">
        <h2>✅ Scan Complete!</h2>
        <p>Found 4 Azure resources</p>
    </div>
    
    <script>
        function startScan() {
            alert('Scanning Azure...');
            document.getElementById('result').style.display = 'block';
        }
    </script>
</body>
</html>
'''

@app.route('/')
def home():
    return redirect('/dashboard')

@app.route('/dashboard')
def dashboard():
    return render_template_string(DASHBOARD)

@app.route('/dashboard/scan_azure')
def scan_azure():
    return redirect('/cloud/discover')

@app.route('/cloud/discover')
def discover():
    return render_template_string(SCAN_PAGE)

@app.route('/health')
def health():
    return jsonify({"status": "ok", "service": "demo"})

if __name__ == '__main__':
    print("🚀 AutoGuardian Demo - Port 5000")
    print("📊 Open: http://localhost:5000/dashboard")
    app.run(host='0.0.0.0', port=5000, debug=False)
