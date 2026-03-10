#!/bin/bash
echo "🔍 VÉRIFICATION COMPLÈTE DU SYSTÈME"
echo "=" * 50

echo ""
echo "1. 📄 Templates vérifiés:"
if [ -f "/app/app/templates/dashboard.html" ]; then
    if grep -q "SCAN AZURE" /app/app/templates/dashboard.html; then
        echo "   ✅ Bouton 'SCAN AZURE' présent dans dashboard"
    else
        echo "   ❌ Bouton SCAN AZURE non trouvé"
    fi
else
    echo "   ❌ dashboard.html non trouvé"
fi

if [ -f "/app/app/templates/discover.html" ]; then
    echo "   ✅ discover.html existe"
else
    echo "   ❌ discover.html manquant - création..."
    # Créer un discover.html simple
    cat > /app/app/templates/discover.html << 'HTML'
<!DOCTYPE html>
<html>
<head>
    <title>AutoGuardian - Cloud Discovery</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; }
        .header { background: #2c3e50; color: white; padding: 30px; border-radius: 10px; }
        .scan-area { border: 2px dashed #3498db; padding: 40px; text-align: center; margin: 30px 0; border-radius: 10px; }
        .btn { background: #e74c3c; color: white; padding: 15px 30px; text-decoration: none; border-radius: 5px; display: inline-block; margin: 10px; }
        .btn:hover { background: #c0392b; }
    </style>
</head>
<body>
    <div class="header">
        <h1>🔍 Cloud Resource Discovery</h1>
        <p>Scan your Azure resources for security analysis</p>
    </div>
    
    <div class="scan-area">
        <h2>Ready to Scan Azure Resources</h2>
        <p>Click below to start the discovery process:</p>
        <a href="#" class="btn" onclick="startScan()">🚀 START AZURE SCAN</a>
        <a href="/dashboard" class="btn" style="background: #3498db;">← Back to Dashboard</a>
    </div>
    
    <div id="results" style="display: none;">
        <h3>✅ Scan Complete!</h3>
        <p>4 resources found. <a href="/cloud/resources">View Resources</a></p>
    </div>
    
    <script>
        function startScan() {
            alert('Scan started! (Demo mode)');
            document.getElementById('results').style.display = 'block';
            
            // Simuler un scan
            setTimeout(() => {
                window.location.href = '/cloud/resources';
            }, 2000);
        }
    </script>
</body>
</html>
HTML
    echo "   ✅ discover.html créé"
fi

echo ""
echo "2. 🌐 Routes vérifiées:"
echo "   Testing /cloud/discover..."
status1=$(curl -s -o /dev/null -w "%{http_code}" http://localhost:5000/cloud/discover)
echo "   /cloud/discover: $status1"

echo "   Testing /scan..."
status2=$(curl -s -o /dev/null -w "%{http_code}" -L http://localhost:5000/scan)
echo "   /scan: $status2 (after redirect)"

echo ""
echo "3. �� Application status:"
if pgrep -f flask > /dev/null; then
    echo "   ✅ Flask is running"
    echo "   Process: $(pgrep -f flask)"
else
    echo "   ❌ Flask is NOT running"
    echo "   Starting Flask..."
    cd /app && flask run --host=0.0.0.0 --port=5000 --reload &
    sleep 3
fi

echo ""
echo "=" * 50
echo "🎯 ACTION REQUISE:"
echo "1. Ouvrez: http://localhost:5000/auth/login"
echo "2. Connectez-vous (utilisez n'importe quel compte existant)"
echo "3. Allez sur: http://localhost:5000/dashboard/"
echo "4. Cherchez 'AZURE CLOUD' et cliquez sur '🚀 SCAN AZURE'"
echo ""
echo "⚠️  Si le bouton ne fonctionne pas:"
echo "   - Essayez directement: http://localhost:5000/cloud/discover"
echo "   - Ou: http://localhost:5000/scan"
echo "   - Ou: http://localhost:5000/scan/quick"
